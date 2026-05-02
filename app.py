import sys

from PyQt5.QtWidgets import QApplication

from storage.db import init_db
from ui.auth_window import AuthDialog
from ui.main_window import MainWindow
from crypto_core.secure_memory import session_manager


def main() -> None:
    init_db()
    app = QApplication(sys.argv)

    while True:
        auth = AuthDialog()
        if auth.exec_() != auth.Accepted:
            # User cancelled login/registration
            break

        main_win = MainWindow()
        main_win.show()
        # Start a nested event loop for the main window
        app.exec_()

        # When main window closed, check if session is cleared (locked)
        if session_manager._key is None:
            # locked or logged out -> back to login dialog
            continue
        else:
            # user closed window without locking; clear and exit
            session_manager.clear_session()
            break

    session_manager.clear_session()
    sys.exit(0)


if __name__ == "__main__":
    main()

