# SPDX-License-Identifier: Apache-2.0
"""The OTel table under its earlier import path. The generated module is
:mod:`capsule_emit._otel_table` (from go/otelcollector/capsuleexporter/table.go),
which sits outside this package so :mod:`capsule_emit.connector` can read it
without a circular import; this module only re-exports it.
"""
from .._otel_table import *  # noqa: F401,F403
from .._otel_table import __all__  # noqa: F401
