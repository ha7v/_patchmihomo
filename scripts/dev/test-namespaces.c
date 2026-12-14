// SPDX-License-Identifier: GPL-2.0-only
/* gcc -O2 -Wall -Wextra -pthread -static test-namespaces.c -o test-namespaces */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <sched.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s failed (errno=%d)\n", \
			__func__, __LINE__, #expr, errno); \
		_exit(1); \
	} \
} while (0)

static ino_t ns_inode(const char *path)
{
	struct stat st;

	CHECK(!stat(path, &st));
	return st.st_ino;
}

static bool child_ok(pid_t pid)
{
	int st;

	return pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) &&
	       WEXITSTATUS(st) == 0;
}

static void clone3_input(void)
{
	const struct clone_args args = {
		.flags = CLONE_NEWPID | CLONE_NEWIPC,
		.exit_signal = SIGCHLD,
	};
	const size_t page = sysconf(_SC_PAGESIZE);
	ino_t pid_ns = ns_inode("/proc/self/ns/pid_for_children");
	ino_t ipc_ns = ns_inode("/proc/self/ns/ipc");
	struct clone_args *ro;
	pid_t child;

	ro = mmap(NULL, page, PROT_READ | PROT_WRITE,
		  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(ro != MAP_FAILED);
	*ro = args;
	CHECK(!mprotect(ro, page, PROT_READ));
	child = syscall(SYS_clone3, ro, sizeof(*ro));
	CHECK(child >= 0);
	if (!child) {
		CHECK(syscall(SYS_getpid) == 1);
		CHECK(ns_inode("/proc/self/ns/ipc") != ipc_ns);
		CHECK(ns_inode("/proc/self/ns/pid") != pid_ns);
		CHECK(!memcmp(ro, &args, sizeof(args)));
		_exit(0);
	}
	CHECK(child_ok(child));
	CHECK(!memcmp(ro, &args, sizeof(args)));
	CHECK(!mprotect(ro, page, PROT_NONE));
	CHECK(syscall(SYS_clone3, ro, sizeof(*ro)) == -1 && errno == EFAULT);
	CHECK(!munmap(ro, page));
	CHECK(ns_inode("/proc/self/ns/pid_for_children") == pid_ns);
	CHECK(ns_inode("/proc/self/ns/ipc") == ipc_ns);
}

static void clone_flags(void)
{
	struct clone_args args = { .flags = CLONE_NEWIPC | CLONE_SYSVSEM,
				   .exit_signal = SIGCHLD };

	CHECK(syscall(SYS_clone3, &args, sizeof(args)) == -1 && errno == EINVAL);
	args.flags = CLONE_NEWUSER | CLONE_FS;
	CHECK(syscall(SYS_clone3, &args, sizeof(args)) == -1 && errno == EINVAL);
	args.flags = CLONE_NEWPID | CLONE_THREAD;
	CHECK(syscall(SYS_clone3, &args, sizeof(args)) == -1 && errno == EINVAL);
}

static void check_msg_info(int queues, int headers, int bytes)
{
	struct msginfo info;

	CHECK(msgctl(0, MSG_INFO, (struct msqid_ds *)&info) >= 0);
	CHECK(info.msgpool == queues);
	CHECK(info.msgmap == headers);
	CHECK(info.msgtql == bytes);
}

static void message_totals(void)
{
	struct { long type; char text[32]; } msg = { 1, "hello" };
	int a, b;
	pid_t child;

	CHECK(!unshare(CLONE_NEWIPC));
	check_msg_info(0, 0, 0);
	a = msgget(IPC_PRIVATE, 0600);
	b = msgget(IPC_PRIVATE, 0600);
	CHECK(a >= 0 && b >= 0);
	CHECK(!msgsnd(a, &msg, 0, IPC_NOWAIT));
	CHECK(!msgsnd(a, &msg, 5, IPC_NOWAIT));
	CHECK(!msgsnd(b, &msg, 3, IPC_NOWAIT));
	check_msg_info(2, 3, 8);
	child = fork();
	if (!child) {
		CHECK(!unshare(CLONE_NEWIPC));
		check_msg_info(0, 0, 0);
		_exit(0);
	}
	CHECK(child_ok(child));
	CHECK(msgrcv(a, &msg, sizeof(msg.text), 0, IPC_NOWAIT) == 0);
	check_msg_info(2, 2, 8);
	CHECK(!msgctl(a, IPC_RMID, NULL));
	check_msg_info(1, 1, 3);
	CHECK(!msgctl(b, IPC_RMID, NULL));
	check_msg_info(0, 0, 0);
}

static void ipc_file_lifetime(void)
{
	struct shmid_ds ds;
	char buf[1024], *data;
	int fd, id, listed;
	ssize_t n;

	CHECK(!unshare(CLONE_NEWIPC));
	id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
	CHECK(id >= 0);
	fd = open("/proc/sysvipc/shm", O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	data = shmat(id, NULL, 0);
	CHECK(data != (void *)-1);
	strcpy(data, "old namespace");
	CHECK(!shmctl(id, IPC_RMID, NULL));
	CHECK(!unshare(CLONE_NEWIPC));
	CHECK(shmctl(id, IPC_STAT, &ds) == -1 && errno == EINVAL);
	CHECK(!strcmp(data, "old namespace"));
	n = read(fd, buf, sizeof(buf) - 1);
	CHECK(n > 0);
	buf[n] = 0;
	CHECK(sscanf(buf, "%*[^\n]\n%*d %d", &listed) == 1 && listed == id);
	CHECK(!close(fd));
	CHECK(!shmdt(data));
}

static void ipc_proc_lifetime(void)
{
	char buf[1024];
	int id, fd, listed;
	ssize_t n;

	CHECK(!unshare(CLONE_NEWIPC));
	id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
	CHECK(id >= 0);
	fd = open("/proc/sysvipc/shm", O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(!unshare(CLONE_NEWIPC));
	/* The open seq_file is the last reference to the first namespace. */
	n = read(fd, buf, sizeof(buf) - 1);
	CHECK(n > 0);
	buf[n] = 0;
	CHECK(sscanf(buf, "%*[^\n]\n%*d %d", &listed) == 1 && listed == id);
	CHECK(!close(fd));
}

/* Make a failed split observable from the other thread. */
static void *reject_unshare(void *arg)
{
	int fd = *(int *)arg;
	int shared = CLONE_FILES | CLONE_FS | CLONE_SYSVSEM;

	CHECK(unshare(shared | CLONE_NEWUTS | CLONE_PARENT) == -1 && errno == EINVAL);
	CHECK(unshare(shared | CLONE_NEWPID) == -1 && errno == EINVAL);
	CHECK(!close(fd));
	CHECK(!chdir("/tmp"));
	return NULL;
}

static void userns_unshare_atomic(void)
{
	pthread_t thread;
	int fd;
	ino_t uts;

	CHECK(!unshare(CLONE_NEWUSER));
	CHECK(!chdir("/"));
	uts = ns_inode("/proc/self/ns/uts");
	fd = open("/", O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0);
	CHECK(!pthread_create(&thread, NULL, reject_unshare, &fd));
	CHECK(!pthread_join(thread, NULL));
	CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
	CHECK(ns_inode(".") == ns_inode("/tmp"));
	CHECK(ns_inode("/proc/self/ns/uts") == uts);
}

struct ns_stats {
	unsigned int retained, limit, bytes, busy;
	unsigned int tracked, pending, peak;
};

static struct ns_stats drained_stats(void)
{
	struct ns_stats s = { 0 };
	unsigned int lowest = UINT32_MAX;
	int stalled = 0;

	/* The outer alarm bounds total runtime. Slow TCG can spend more than
	 * six seconds draining a batch, so time out on lack of progress.
	 */
	while (stalled < 120) {
		FILE *f = fopen("/proc/droid_lkm/features", "r");
		char line[512];
		bool pid = false, ipc = false;

		CHECK(f);
		while (fgets(line, sizeof(line), f)) {
			if (sscanf(line, "pidns objects %u retained of %u, %u bytes each, busy=%u",
				   &s.retained, &s.limit, &s.bytes, &s.busy) == 4)
				pid = true;
			if (sscanf(line, "ipcns objects %u tracked, %u pending, %u peak pending",
				   &s.tracked, &s.pending, &s.peak) == 3)
				ipc = true;
		}
		CHECK(!fclose(f) && pid && ipc);
		if (!s.busy && !s.tracked && !s.pending)
			return s;
		if (s.tracked < lowest) {
			lowest = s.tracked;
			stalled = 0;
		} else {
			stalled++;
		}
		usleep(50000);
	}
	fprintf(stderr, "drain timeout pid_busy=%u ipc=%u pending=%u\n",
		s.busy, s.tracked, s.pending);
	_exit(1);
}

static void pidns_retention(void)
{
	enum { rounds = 200 };
	struct ns_stats before = drained_stats(), after;
	int i, fd = -1;
	struct clone_args args = {
		.flags = CLONE_NEWPID | CLONE_PIDFD,
		.pidfd = (uintptr_t)&fd,
		.exit_signal = SIGCHLD,
	};

	for (i = 0; i < rounds; i++) {
		pid_t child = syscall(SYS_clone3, &args, sizeof(args));

		if (!child)
			_exit(syscall(SYS_getpid) != 1);
		CHECK(child_ok(child));
		if (!i) {
			/* Keep the first struct pid past wait and all subsequent exits. */
			args.flags = CLONE_NEWPID;
			args.pidfd = 0;
		}
	}
	after = drained_stats();
	CHECK(!close(fd));
	CHECK(after.retained == before.retained + rounds && after.retained <= after.limit);
	CHECK(after.bytes > 0);
	printf("PID rounds=%d retained=%u->%u limit=%u payload_delta=%u busy=%u\n",
	       rounds, before.retained, after.retained, after.limit, rounds * after.bytes,
	       after.busy);
}

static void ipcns_batch(void)
{
	enum { workers = 8, rounds = 32 };
	pid_t children[workers];
	struct ns_stats after;
	int i, j, gate[2];

	(void)drained_stats();
	CHECK(!pipe(gate));
	for (i = 0; i < workers; i++) {
		children[i] = fork();
		CHECK(children[i] >= 0);
		if (!children[i]) {
			char c;

			close(gate[1]);
			CHECK(!read(gate[0], &c, 1));
			for (j = 0; j < rounds; j++) {
				CHECK(!unshare(CLONE_NEWIPC));
				check_msg_info(0, 0, 0);
				CHECK(msgget(IPC_PRIVATE, 0600) >= 0);
			}
			_exit(0);
		}
	}
	close(gate[0]);
	close(gate[1]);
	for (i = 0; i < workers; i++)
		CHECK(child_ok(children[i]));
	after = drained_stats();
	CHECK(after.peak > 0);
	printf("IPC workers=%d rounds=%d tracked=%u pending=%u peak=%u\n",
	       workers, rounds, after.tracked, after.pending, after.peak);
}

struct map_race {
	int fd;
	atomic_int readers;
};

static const char map_new[] = "7 1000 3\n50 2000 8\n";

static void *read_maps(void *data)
{
	struct map_race *race = data;
	const char *old = "         0          0 4294967295\n";
	const char *new = "         7       1000          3\n        50       2000          8\n";
	bool started = false;
	char buf[128];

	for (;;) {
		ssize_t n = pread(race->fd, buf, sizeof(buf) - 1, 0);

		CHECK(n > 0);
		buf[n] = 0;
		if (started && !strcmp(buf, new))
			return NULL;
		if (strcmp(buf, old)) {
			fprintf(stderr, "unexpected map (%zd bytes): [%s]\n", n, buf);
			_exit(1);
		}
		if (!started) {
			started = true;
			atomic_fetch_add(&race->readers, 1);
		}
		sched_yield();
	}
}

static void map_consistency(void)
{
	const char *paths[] = { "/proc/self/uid_map", "/proc/self/gid_map" };
	int round, i, j;

	for (round = 0; round < 16; round++) {
		pid_t child = fork();

		if (child) {
			CHECK(child_ok(child));
			continue;
		}
		alarm(5);
		CHECK(!unshare(CLONE_NEWUSER));
		for (i = 0; i < 2; i++) {
			pthread_t threads[2];
			struct map_race race = { .fd = open(paths[i], O_RDWR) };

			CHECK(race.fd >= 0);
			for (j = 0; j < 2; j++)
				CHECK(!pthread_create(&threads[j], NULL, read_maps, &race));
			while (atomic_load(&race.readers) < 2)
				sched_yield();
			CHECK(write(race.fd, map_new, sizeof(map_new) - 1) == sizeof(map_new) - 1);
			for (j = 0; j < 2; j++)
				CHECK(!pthread_join(threads[j], NULL));
			CHECK(!close(race.fd));
		}
		_exit(0);
	}
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} tests[] = {
		{ "clone3_input", clone3_input },
		{ "clone_flags", clone_flags },
		{ "message_totals", message_totals },
		{ "ipc_file_lifetime", ipc_file_lifetime },
		{ "ipc_proc_lifetime", ipc_proc_lifetime },
		{ "userns_unshare_atomic", userns_unshare_atomic },
		{ "pidns_retention", pidns_retention },
		{ "ipcns_batch", ipcns_batch },
		{ "map_consistency", map_consistency },
	};
	unsigned int i, count = 0, failed = 0;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		pid_t child;
		bool ok;

		if (argc > 1 && strcmp(argv[1], tests[i].name))
			continue;
		if ((tests[i].run == userns_unshare_atomic || tests[i].run == map_consistency) &&
		    argc == 1 &&
		    access("/proc/droid_lkm_misc/status", F_OK))
			continue;
		if ((tests[i].run == pidns_retention || tests[i].run == ipcns_batch) &&
		    argc == 1 && access("/proc/droid_lkm/features", F_OK))
			continue;
		child = fork();
		if (!child) {
			alarm(30);
			tests[i].run();
			fflush(stdout);
			_exit(0);
		}
		ok = child_ok(child);
		printf("%s %s\n", ok ? "PASS" : "FAIL", tests[i].name);
		fflush(stdout);
		failed += !ok;
		count++;
	}
	return count && !failed ? EXIT_SUCCESS : EXIT_FAILURE;
}
