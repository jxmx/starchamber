#!/usr/bin/env bash
# Publish a release, or collect an existing release's builds.
#
#   scripts/release.sh          tag the next version (v1, v2, v3...) at HEAD
#   scripts/release.sh v7       tag v7 at HEAD (must be higher than every tag)
#   scripts/release.sh collect  download the latest release's builds
#   scripts/release.sh collect v2
#
# Releasing runs the tests, pushes main if it is ahead of origin, tags HEAD,
# pushes the tag, waits for .github/workflows/release.yml to build and
# publish the release, then downloads the builds into dist/vN and checks
# them against SHA256SUMS. Needs git and an authenticated gh.
set -euo pipefail

cd "$(dirname "$0")/.."
remote=origin
branch=main

die() { echo "release: $*" >&2; exit 1; }

# highest prints the highest version number among the tags, or 0.
highest() {
	git tag --list 'v*' | grep -E '^v[1-9][0-9]*$' | sed 's/^v//' | sort -n | tail -1 | grep . || echo 0
}

collect() {
	local tag=$1 dir
	dir=dist/$tag
	rm -rf "$dir"
	mkdir -p "$dir"
	gh release download "$tag" --dir "$dir"
	(cd "$dir" && sha256sum -c --quiet SHA256SUMS) || die "checksums do not match in $dir"
	find "$dir" -type f ! -name SHA256SUMS -exec chmod +x {} +
	echo
	echo "Builds of $tag, checksums verified:"
	ls -1 "$dir" | sed "s|^|  $dir/|"
}

command -v gh >/dev/null || die "gh (the GitHub CLI) is not installed"
gh auth status >/dev/null 2>&1 || die "gh is not logged in: run gh auth login"

if [[ ${1:-} == collect ]]; then
	tag=${2:-$(gh release view --json tagName -q .tagName)}
	collect "$tag"
	exit 0
fi

# Preconditions: a clean main that origin/main can fast-forward to.
[[ $(git symbolic-ref --short HEAD) == "$branch" ]] || die "not on $branch"
[[ -z $(git status --porcelain) ]] || die "the working tree has uncommitted changes"
git fetch --quiet --tags "$remote"
git merge-base --is-ancestor "$remote/$branch" HEAD || die "$branch is behind or has diverged from $remote/$branch: pull first"

n=$(( $(highest) + 1 ))
tag=${1:-v$n}
[[ $tag =~ ^v[1-9][0-9]*$ ]] || die "$tag is not a version: use v1, v2, v3..."
(( ${tag#v} >= n )) || die "$tag is not higher than the existing v$(highest)"
[[ -z $(git tag --points-at HEAD --list 'v*') ]] || die "HEAD is already released as $(git tag --points-at HEAD --list 'v*' | tr '\n' ' ')"

echo "Releasing $tag at $(git log -1 --format='%h %s')"
make test

if [[ $(git rev-parse HEAD) != $(git rev-parse "$remote/$branch") ]]; then
	git push "$remote" "$branch"
fi
git tag -a "$tag" -m "Starchamber $tag"
git push "$remote" "$tag"

# Wait for the workflow run that the tag started.
echo "Waiting for the release workflow..."
run=
for _ in $(seq 60); do
	run=$(gh run list --workflow release.yml --branch "$tag" --event push --limit 1 --json databaseId -q '.[0].databaseId')
	[[ -n $run ]] && break
	sleep 5
done
[[ -n $run ]] || die "no release workflow run started for $tag"
gh run watch "$run" --exit-status --interval 10 >/dev/null ||
	die "the release workflow failed: gh run view $run --log-failed"

collect "$tag"
echo
gh release view "$tag" --json url -q .url
