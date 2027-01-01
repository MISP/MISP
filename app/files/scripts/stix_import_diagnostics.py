"""Public diagnostics for STIX uploads, separate from the event payload."""

from itertools import chain, islice


def import_result(parser, version):
    result = {'success': 1, 'stix_version': version}
    # MISP imports one event. Bound the total across all recording IDs.
    # Error details can contain internal tracebacks and stay in debug logs.
    counts = parser.diagnostics()['counts']
    if counts['warnings'] or counts['errors']:
        messages = chain.from_iterable(parser.warnings.values())
        warnings = [
            text if len(text) <= 384 else text[:383] + '…'
            for text in islice(messages, 10)
        ]
        result['stix_conversion'] = {'counts': counts, 'warnings': warnings}
    return result
