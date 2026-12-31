#!/bin/sh
# Takes the test vectors from a commit of the specification's repository.
#   scripts/update-vectors.sh <path to its checkout> [<commit>]
set -eu
from=$1
commit=$(git -C "$from" rev-parse --verify "${2:-HEAD}^{commit}")
cd "$(dirname "$0")/../vectors"
rm -f ./*.json
for file in $(git -C "$from" ls-tree --name-only "$commit:ref/vectors" | grep '\.json$'); do
  git -C "$from" show "$commit:ref/vectors/$file" > "$file"
done
echo "$commit" > COMMIT
echo "vectors are of $commit"
