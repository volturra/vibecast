import threading
import types
import unittest
from unittest import mock

from kodi_stubs import xbmc, xbmcgui


class Action:
    def __init__(self, action_id):
        self._action_id = action_id

    def getId(self):
        return self._action_id


from settings_ui import (
    ACTION_NAV_BACK,
    ACTION_PREVIOUS_MENU,
    SETTING_LIST_ID,
    AppSettingsDialog,
    _prompt_for_value,
)
from settings_model import AppSetting


class AppSettingsDialogTests(unittest.TestCase):
    def test_back_actions_close_before_initialization_and_focus_guards(self):
        for action_id in (ACTION_PREVIOUS_MENU, ACTION_NAV_BACK):
            with self.subTest(action_id=action_id):
                dialog = AppSettingsDialog()

                dialog.onAction(Action(action_id))

                self.assertTrue(dialog.closed)

    def test_open_prompt_does_not_block_the_service_thread(self):
        user_answered = threading.Event()
        submitted = threading.Event()
        changes = []

        class Dialog:
            def select(self, *_args, **_kwargs):
                user_answered.wait(5)
                return 1

        def submit(*change):
            changes.append(change)
            submitted.set()

        setting = types.SimpleNamespace(
            key="hd", label="HD", kind="boolean", value=False, options=(), writable=True
        )
        dialog = AppSettingsDialog()
        dialog.bind(types.SimpleNamespace(connected=True), submit)
        dialog._selected_app = lambda: types.SimpleNamespace(app_key="svt")
        dialog._selected_setting = lambda: setting
        with mock.patch.object(xbmcgui, "Dialog", Dialog, create=True):
            dialog.onClick(SETTING_LIST_ID)
            self.assertEqual(changes, [])
            user_answered.set()
            self.assertTrue(submitted.wait(5))
        self.assertEqual(changes, [("svt", "hd", True)])

    def test_typed_values(self):
        for kind, entered, confirmed, expected in (
            ("string", "", False, (False, None)),
            ("string", "", True, (True, "")),
            ("integer", "-3", True, (True, -3)),
            ("number", "1.5", True, (True, 1.5)),
            ("number", "1.5", False, (False, None)),
            ("number", "nan", True, (False, None)),
            ("integer", "11", True, (False, None)),
            ("integer", "x", True, (False, None)),
        ):
            with self.subTest(kind=kind, entered=entered, confirmed=confirmed):
                setting = AppSetting.from_wire(
                    {
                        "key": "k",
                        "label": "K",
                        "kind": kind,
                        "value": 0,
                        "writable": True,
                        "min": -5,
                        "max": 10,
                    }
                )
                keyboard = mock.Mock()
                keyboard.isConfirmed.return_value = confirmed
                keyboard.getText.return_value = entered
                with (
                    mock.patch.object(
                        xbmc, "Keyboard", return_value=keyboard, create=True
                    ) as opened,
                    mock.patch.object(xbmcgui, "Dialog", mock.MagicMock(), create=True),
                ):
                    self.assertEqual(_prompt_for_value(setting), expected)
                self.assertEqual(opened.call_args.args[0], "0")

    def test_status_shows_whether_the_server_is_connected(self):
        for connected, label in ((True, "Connected"), (False, "Disconnected")):
            controls = {}
            dialog = AppSettingsDialog()
            dialog.getControl = lambda id_, controls=controls: controls.setdefault(
                id_, mock.MagicMock()
            )
            dialog.bind(types.SimpleNamespace(connected=connected, apps=()), None)
            dialog.onInit()
            controls[10].setLabel.assert_called_once_with(label)
            controls[13].setVisible.assert_called_once_with(connected)


if __name__ == "__main__":
    unittest.main()
