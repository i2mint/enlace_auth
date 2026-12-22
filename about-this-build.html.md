# About this build

This documentation was built on **2026-12-22 01:21 UTC** from commit e67f9a6 on branch main, for **enlace_auth 0.1.95** (from pyproject.toml).

#### NOTE
Nothing suggests a mismatch: the tree was clean at the commit above, and the documented version is the one on PyPI.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | e67f9a6287ac35ca70d3857ca4872bf26c370ea0 |
| Branch              | main                                     |
| Tags at this commit | 0.1.95                                   |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 50943180120                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | f3fd3e3e59bbccec684a942ddae042e92fd27f57 (in the history of the built commit) |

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

Latest release: 0.1.95, the same as the documented version.

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout e67f9a6287ac35ca70d3857ca4872bf26c370ea0
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
