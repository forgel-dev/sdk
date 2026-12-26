"""PEP 440 normalisation of the version the sdk distribution declares.

The single declared version value lives in the package's ``__init__`` module.
This helper turns a declared pre-release spelling such as ``0.1.0-alpha.7``
into the PEP 440 form that installers record and the package reports.
"""

from __future__ import annotations

import re

_VERSION_PATTERN = re.compile(
    r"""
    ^v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:
        -(?P<post_n1>[0-9]+)
        |
        [-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?
    )?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    $
    """,
    re.VERBOSE | re.IGNORECASE,
)

_PRE_RELEASE_LABELS = {
    "a": "a",
    "alpha": "a",
    "b": "b",
    "beta": "b",
    "c": "rc",
    "pre": "rc",
    "preview": "rc",
    "rc": "rc",
}


def normalize(value: str) -> str:
    """Return the canonical PEP 440 spelling of a declared version value."""
    match = _VERSION_PATTERN.match(value.strip())
    if match is None:
        raise ValueError(f"not a valid PEP 440 version: {value!r}")

    parts: list[str] = []
    epoch = match.group("epoch")
    if epoch is not None and int(epoch) != 0:
        parts.append(f"{int(epoch)}!")
    release = ".".join(
        str(int(segment)) for segment in match.group("release").split(".")
    )
    parts.append(release)

    pre_label = match.group("pre_l")
    if pre_label is not None:
        pre_number = match.group("pre_n")
        parts.append(
            f"{_PRE_RELEASE_LABELS[pre_label.lower()]}"
            f"{int(pre_number) if pre_number is not None else 0}"
        )

    if match.group("post_n1") is not None:
        parts.append(f".post{int(match.group('post_n1'))}")
    elif match.group("post_l") is not None:
        post_number = match.group("post_n2")
        parts.append(
            f".post{int(post_number) if post_number is not None else 0}"
        )

    if match.group("dev_l") is not None:
        dev_number = match.group("dev_n")
        parts.append(
            f".dev{int(dev_number) if dev_number is not None else 0}"
        )

    local = match.group("local")
    if local is not None:
        parts.append("+" + re.sub(r"[-_.]", ".", local.lower()))

    return "".join(parts)
