#!/bin/sh
# Usage: branch-names.sh BRANCH SHA FEDORA
#
# Prints GROUP= and BRANCH_RELEASE= for $GITHUB_ENV: main's RPMs go to
# fedora-FEDORA with no suffix; another branch's go to a group of its own,
# with the branch and commit in the release, which takes no '-'. The
# prune workflow names the groups it empties with this too.
set -eu
branch=$1 sha=$2 fedora=$3
if [ "$branch" = main ]; then
    echo "GROUP=fedora-$fedora"
    echo "BRANCH_RELEASE="
    exit 0
fi
slug=$(printf %s "$branch" | tr A-Z a-z | tr -c a-z0-9- -)
echo "GROUP=branch-$slug-fedora-$fedora"
echo "BRANCH_RELEASE=$(printf %s "$slug" | tr - _).$(printf %s "$sha" | cut -c1-7)"
