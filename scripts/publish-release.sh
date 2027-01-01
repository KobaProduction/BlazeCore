#!/usr/bin/env bash
set -euo pipefail

tag_commit() {
    gh api "$repo/git/ref/tags/$RELEASE_TAG" --jq .object.sha
}

repo="repos/$GITHUB_REPOSITORY"
inventory=$(python3 scripts/release_assets.py)
mapfile -t files <<< "$inventory"
[[ ${#files[@]} -gt 0 && -n "$inventory" ]]
releases=$(gh api --paginate "$repo/releases" --jq '.[] | {id,tag_name,draft,prerelease,target_commitish,name}')

verify_assets() {
    local assets file digest
    assets=$(gh api "$repo/releases/$1/assets")
    test "$(jq 'length' <<< "$assets")" -eq "${#files[@]}"
    for file in "${files[@]}"; do
        digest=""
        if [[ "$STABLE_RELEASE" == false ]]; then
            digest="sha256:$(sha256sum "release-artifacts/$file" | cut -d' ' -f1)"
        fi
        jq -e --arg file "$file" --arg digest "$digest" '
          any(.[]; .name == $file and .state == "uploaded" and .size > 0
            and (.digest | test("^sha256:[a-f0-9]{64}$"))
            and ($digest == "" or .digest == $digest))' <<< "$assets" > /dev/null
    done
}

# Only remove our published Nightlies. Re-read status before deleting anything.
rotate_nightlies() {
    local tag id
    while read -r tag id; do
        [[ -n "$tag" && "$tag" != "$RELEASE_TAG" ]] || continue
        [[ "$tag" =~ ^nightly-[0-9]+\.[0-9]+\.[0-9]+$ || "$tag" =~ ^v[0-9]+\.[0-9]+$ ]] || continue
        gh api "$repo/releases/$id" | jq -e --arg tag "$tag" '
          .tag_name == $tag and .prerelease and (.draft | not)
          and (.name | startswith("BlazeCore Nightly "))' > /dev/null
        gh release delete "$tag" --yes --cleanup-tag
    done < <(jq -r 'select(.prerelease and (.draft | not)
        and ((.name // "") | startswith("BlazeCore Nightly "))) | [.tag_name,.id] | @tsv' <<< "$releases")
}

branch=master
if [[ "$STABLE_RELEASE" == true ]]; then branch=stable; fi
head_sha=$(gh api "$repo/branches/$branch" --jq .commit.sha)
if [[ "$head_sha" != "$GITHUB_SHA" ]]; then
    current=false
    if [[ "$branch" == master ]]; then
        current=$(python3 scripts/release_inputs.py current "$GITHUB_SHA" "$head_sha")
    fi
    if [[ "$current" != true ]]; then
        echo "$branch has moved. Skipping stale publication."
        exit 0
    fi
fi

if [[ "$STABLE_RELEASE" == true ]]; then
    candidate=$(jq -sc --arg sha "$GITHUB_SHA" '
        map(select((.draft | not) and .target_commitish == $sha
          and (.tag_name | test("^v[0-9]+[.][0-9]+$"))
          and ((.name // "") | test("^BlazeCore (Nightly|Stable) "))))
        | max_by(.tag_name | split(".")[1] | tonumber) // empty' <<< "$releases")
    if [[ -z "$candidate" ]]; then
        echo "No published Nightly for $GITHUB_SHA. Advance stable to the Nightly commit." >&2
        exit 1
    fi
    RELEASE_TAG=$(jq -r .tag_name <<< "$candidate")
    test "$(tag_commit)" = "$GITHUB_SHA"
    verify_assets "$(jq -r .id <<< "$candidate")"
    if jq -e .prerelease <<< "$candidate" > /dev/null; then
        gh release edit "$RELEASE_TAG" --prerelease=false --latest --title "BlazeCore Stable ${RELEASE_TAG#v}"
    fi
    echo "tag=$RELEASE_TAG" >> "$GITHUB_OUTPUT"
    exit 0
fi

[[ "$RELEASE_TAG" == "v$RELEASE_VERSION" && "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+$ ]]
if jq -se --argjson run "$GITHUB_RUN_NUMBER" '
    any(.[]; (.draft | not) and (.tag_name | test("^v[0-9]+[.][0-9]+$"))
        and (.tag_name | split(".")[1] | tonumber) > $run)' <<< "$releases" > /dev/null; then
    echo "A newer run was already published."
    exit 0
fi

tagged_commit=$(gh api "$repo/git/matching-refs/tags/$RELEASE_TAG" \
    --jq ".[] | select(.ref == \"refs/tags/$RELEASE_TAG\") | .object.sha")
if [[ -n "$tagged_commit" ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
fi

release=$(jq -sc --arg tag "$RELEASE_TAG" 'map(select(.tag_name == $tag)) | first // empty' <<< "$releases")
if [[ -n "$release" && "$(jq -r '.draft' <<< "$release")" == false ]]; then
    test "$tagged_commit" = "$GITHUB_SHA"
    STABLE_RELEASE=true verify_assets "$(jq -r .id <<< "$release")"
    if jq -e .prerelease <<< "$release" > /dev/null; then rotate_nightlies; fi
    echo "Release $RELEASE_TAG already published."
    echo 'published=true' >> "$GITHUB_OUTPUT"
    exit 0
fi

if [[ -z "$release" ]]; then
    source_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$GITHUB_SHA"
    gh release create "$RELEASE_TAG" --draft --target "$GITHUB_SHA" --prerelease --latest=false \
        --title "BlazeCore Nightly $RELEASE_VERSION" \
        --notes "Source commit: $GITHUB_SHA · [License]($source_url/LICENSE) · [Third-party notices]($source_url/THIRD_PARTY_NOTICES.md)"
else
    jq -e --arg sha "$GITHUB_SHA" '.draft and .prerelease and .target_commitish == $sha' <<< "$release" >/dev/null
fi

for file in "${files[@]}"; do
    gh release upload "$RELEASE_TAG" "release-artifacts/$file" --clobber
done
release_id=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
    --jq ".[] | select(.tag_name == \"$RELEASE_TAG\" and .draft) | .id")
[[ "$release_id" =~ ^[0-9]+$ ]]
verify_assets "$release_id"
gh release edit "$RELEASE_TAG" --target "$GITHUB_SHA" --draft=false --prerelease --latest=false
test "$(tag_commit)" = "$GITHUB_SHA"
gh api "$repo/releases/$release_id" | jq -e '.prerelease and (.draft | not)' > /dev/null
rotate_nightlies
echo 'published=true' >> "$GITHUB_OUTPUT"
