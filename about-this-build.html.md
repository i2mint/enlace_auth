# About this build

This documentation was built on **2026-12-22 01:35 UTC** from commit 0b55966 on branch main, for **enlace_auth 0.1.96** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.96) is ahead of the latest release on PyPI (0.1.95): these docs describe unreleased code.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 0b559660ca7cf2727145ce4e0eb90ce48e3f1116 |
| Branch              | main                                     |
| Tags at this commit | 0.1.96                                   |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 50945303464                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | a05c872e1fe893f4761991e099e4d4b11c4c12b0 (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.26  |
| Sphinx   | 9.1.1   |
| docutils | 0.22.4  |
| Python   | 3.12.16 |

## Configuration as resolved

|               |                                         |
|---------------|-----------------------------------------|
| theme         | auto (Sphinx theme pydata_sphinx_theme) |
| accent        | #0e599d                                 |
| api_generator | autosummary                             |
| ignore        | tests/, scrap/, examples/               |
| agent_outputs | true                                    |
| aggregates    | md                                      |
| ai_artifacts  | true                                    |

## Package on PyPI

Latest release: 0.1.95, older than the documented version (0.1.96).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 0b559660ca7cf2727145ce4e0eb90ce48e3f1116
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
