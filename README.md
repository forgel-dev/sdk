# Forgel SDK

Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract.

## Requirements

- Python 3.11 or newer.
- The Python standard library is the only runtime requirement. The package
  declares no third-party dependency, and installing it fetches nothing.

## Installation

Install the package from a checkout of this repository, without a package
index and without dependency resolution:

    python3 -m pip install --no-index --no-deps .

The command needs no network access and contacts no package index; a standard
Python installation is enough to build and install the package.

## Public import name and version

The distribution is named `sdk`, and its public import name is `sdk`.

    import sdk

    print(sdk.__version__)

`sdk.__version__` reports the version of the installed package. It is the same
value the installation records for the distribution, and both come from one
declared version value, so they cannot drift apart. The recorded version is
also visible through the standard library:

    import importlib.metadata

    print(importlib.metadata.version("sdk"))

Installing and importing the package needs neither the Forgel engine nor any
other part of the product.
