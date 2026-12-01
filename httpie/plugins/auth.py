"""Shared conversion of raw credentials into an authentication object."""


def get_auth_from_raw(plugin, raw_auth, *, prepare_credentials=None):
    """Resolve credentials, allowing the CLI to apply its prompting policy."""
    # argtypes imports sessions, so importing it eagerly introduces a cycle.
    from ..cli.argtypes import AuthCredentials, parse_auth

    plugin.raw_auth = raw_auth
    credentials = {'username': None, 'password': None}
    if plugin.auth_parse:
        parsed = raw_auth if isinstance(raw_auth, AuthCredentials) else parse_auth(raw_auth)
        if prepare_credentials is not None:
            prepare_credentials(parsed)
        credentials = {'username': parsed.key, 'password': parsed.value}
    return plugin.get_auth(**credentials)
