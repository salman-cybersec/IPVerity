from ipverity.app import main


def test_desktop_entry_point_is_available():
    assert callable(main)
