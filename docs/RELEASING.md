# Releasing

Automation could not land files under `.github/workflows/` (the GitHub App integration returns `403 Resource not accessible by integration` for workflow files), so the release workflow is documented here ready to land by a human or a `gh`-authenticated session. Until it lands, releases are manual: `gh release create vX.Y.Z --generate-notes`.

## Ready-to-land `.github/workflows/release.yml`

```yaml
name: Release

# Tag-driven release: pushing a v* tag creates a GitHub Release with
# generated notes and publishes the container image to GHCR.
# Nothing is published from ordinary pushes to main.
on:
  push:
    tags: ["v*"]

permissions:
  contents: write
  packages: write

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Create GitHub Release
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release create "$GITHUB_REF_NAME" --generate-notes --verify-tag
      - name: Build and publish container image to GHCR
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          echo "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
          IMAGE="ghcr.io/${GITHUB_REPOSITORY,,}"
          docker build -t "$IMAGE:$GITHUB_REF_NAME" -t "$IMAGE:latest" .
          docker push "$IMAGE:$GITHUB_REF_NAME"
          docker push "$IMAGE:latest"
```

## Also ready to add to CI

A container-build job (validates the Dockerfile on every push):

```yaml
jobs:
  docker:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build container image (validates Dockerfile + lockfile install)
        run: docker build -t hygiene-check .
```
