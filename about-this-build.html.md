# About this build

This documentation was built on **2026-12-27 08:02 UTC** from commit 80d60b7 on branch main, for **enlace_auth 0.1.151** (from pyproject.toml).

#### NOTE
Nothing suggests a mismatch: the tree was clean at the commit above, and the documented version is the one on PyPI.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 80d60b72b5828d1c0effaa862e0690fdccda49fd |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 52077875482                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 80d60b72b5828d1c0effaa862e0690fdccda49fd (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.32  |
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

Latest release: 0.1.151, the same as the documented version.

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 80d60b72b5828d1c0effaa862e0690fdccda49fd
pip install "epythet==0.2.32"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
