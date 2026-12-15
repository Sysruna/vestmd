# Contributing to vestmd

Thank you for contributing to `vestmd` (`VEST.md`).

## Naming Discipline
Always refer to the project, CLI, packages, and protocol as **`vestmd`** or **`VEST.md`** (never standalone `vest`, which collides with existing packages and trademarks).

## Developer Certificate of Origin (DCO)
All commits must include a `Signed-off-by:` trailer:

```bash
git commit -s -m "feat: add new parameter guard"
```

## Contribution Licensing

By submitting a pull request, you agree that your contribution is licensed under the Apache-2.0 License.

## Running the 3-Gate Verification Locally
```bash
python3 -m unittest discover -s tests -v
```
