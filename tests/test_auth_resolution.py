"""Regression coverage for the shared CLI/session credential pipeline."""
from unittest import mock

import pytest

from httpie.cli.argtypes import AuthCredentials, parse_auth
from httpie.plugins import AuthPlugin
from httpie.plugins.auth import get_auth_from_raw
from httpie.plugins.registry import plugin_manager
from httpie.sessions import Session
from .utils import MockEnvironment


class RecordingPlugin(AuthPlugin):
    auth_type = 'cs3-auth-resolution'

    def get_auth(self, username=None, password=None):
        return self.raw_auth, username, password


@pytest.mark.parametrize('raw, expected', [
    ('user:password', ('user', 'password')),
    ('user:', ('user', '')),
    ('user', ('user', None)),
    (':password', ('', 'password')),
    ('user:pass:word', ('user', 'pass:word')),
    (r'user\:name:pass', ('user:name', 'pass')),
])
def test_shared_raw_credentials(raw, expected):
    plugin = RecordingPlugin()
    assert get_auth_from_raw(plugin, raw) == (raw, *expected)


def test_preparsed_credentials_are_not_parsed_twice():
    credentials = parse_auth('user:password')
    with mock.patch('httpie.cli.argtypes.parse_auth', side_effect=AssertionError('parsed twice')):
        assert get_auth_from_raw(RecordingPlugin(), credentials) == (credentials, 'user', 'password')


def test_prepare_runs_before_plugin_and_can_update_raw_auth():
    plugin = RecordingPlugin()

    def prepare(credentials):
        credentials.value = 'prompted'
        plugin.raw_auth = credentials.key + ':' + credentials.value

    assert get_auth_from_raw(plugin, 'user', prepare_credentials=prepare) == ('user:prompted', 'user', 'prompted')


def test_raw_plugin_never_parses_or_prepares():
    plugin = RecordingPlugin()
    plugin.auth_parse = False
    with mock.patch('httpie.cli.argtypes.parse_auth', side_effect=AssertionError('unexpected parse')):
        assert get_auth_from_raw(plugin, 'Bearer opaque', prepare_credentials=mock.Mock(side_effect=AssertionError('unexpected prompt'))) == ('Bearer opaque', None, None)


@pytest.mark.parametrize('payload, expected', [
    ({'type': RecordingPlugin.auth_type, 'raw_auth': 'user:password'}, ('user:password', 'user', 'password')),
    ({'type': RecordingPlugin.auth_type, 'raw_auth': 'user'}, ('user', 'user', None)),
    ({'type': RecordingPlugin.auth_type, 'username': 'old', 'password': 'legacy'}, (None, 'old', 'legacy')),
    ({'type': None, 'raw_auth': 'ignored'}, None),
])
def test_session_formats_remain_noninteractive(tmp_path, payload, expected):
    plugin_manager.register(RecordingPlugin)
    try:
        session = Session(tmp_path/'session.json', env=MockEnvironment(), bound_host='example.org', session_id='test')
        session['auth'] = payload
        with mock.patch.object(AuthCredentials, 'prompt_password', side_effect=AssertionError('session prompted')):
            assert session.auth == expected
    finally:
        plugin_manager.unregister(RecordingPlugin)


def test_preparation_failure_does_not_call_plugin():
    plugin = RecordingPlugin()
    plugin.get_auth = mock.Mock(side_effect=AssertionError('must not run'))
    with pytest.raises(ValueError, match='cannot prompt'):
        get_auth_from_raw(plugin, 'user', prepare_credentials=mock.Mock(side_effect=ValueError('cannot prompt')))
    plugin.get_auth.assert_not_called()
