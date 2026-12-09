#!/bin/sh
# deploy deps through the LKM-SDK at the pinned rev
# .sdk-version pins the SDK, cloned once into .sdk/ (gitignored)
# a rev that is not a commit id falls back to the SDK default branch
set -e

cd "$(dirname "$0")/.."

SDKREV=$(cat .sdk-version)
SDK_URL='git@github.com:ha7v/KMSDK.git'

if [ ! -e .sdk/.git ]; then
	rm -rf .sdk
	git clone "$SDK_URL" .sdk
else
	git -C .sdk remote set-url origin "$SDK_URL"
fi

case $SDKREV in
[0-9a-f]*)
	git -C .sdk fetch origin 2>/dev/null || true
	git -C .sdk checkout "$SDKREV"
	;;
*)
	# anything but a commit id follows the default branch
	git -C .sdk fetch origin
	git -C .sdk checkout -q FETCH_HEAD
	;;
esac

# Wave 1: use the forks until upstream PRs 1-5 merge.
for _repo in KallRecon Type_info KernCall HooKern; do
	GIT_CONFIG_PARAMETERS="${GIT_CONFIG_PARAMETERS:+${GIT_CONFIG_PARAMETERS} }'url.https://github.com/ha7v/${_repo}.git.insteadOf=https://github.com/Dere3046/${_repo}.git'"
done
export GIT_CONFIG_PARAMETERS

exec .sdk/scripts/sdk install
