from pymisp import PyMISP


class CachedPyMISP(PyMISP):
    """PyMISP that fetches the instance version and describeTypes once per
    process instead of on every connection; the user lookup still runs, so a
    bad key or a role without API access still fails on construction."""

    _instance_version = None
    _describe_types = None

    @property
    def misp_instance_version(self):
        if CachedPyMISP._instance_version is None:
            response = super().misp_instance_version
            if 'version' not in response:
                return response
            # getVersion also carries the caller's permissions: keep only the
            # fields every user shares
            shared = ('version', 'pymisp_recommended_version')
            CachedPyMISP._instance_version = {
                k: response[k] for k in shared if k in response
            }
        return CachedPyMISP._instance_version

    @property
    def describe_types_remote(self):
        if CachedPyMISP._describe_types is None:
            CachedPyMISP._describe_types = super().describe_types_remote
        return CachedPyMISP._describe_types
