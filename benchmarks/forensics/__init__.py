"""Third-pillar (forensics) measurements. They import the second pillar's parts in ``benchmarks.recovery``.

Importing the package registers the third pillar's resource kinds with the shared teardown
(``benchmarks.forensics.teardown_kinds``), so a manifest that holds an access point or an audit configuration can be torn down
by ``benchmarks.recovery.teardown`` without the second pillar knowing about them.
"""

from benchmarks.forensics import teardown_kinds as _teardown_kinds  # noqa: F401  (registers the kinds)
