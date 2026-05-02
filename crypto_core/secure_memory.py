class SessionManager:
    """
    Simple session manager to hold the in-memory encryption key.
    Tries to overwrite key material on clear, but Python cannot
    guarantee complete removal from memory.
    """

    def __init__(self) -> None:
        self._key: bytearray | None = None
        self._user_id: int | None = None
        self._username: str | None = None

    def set_session(self, user_id: int, username: str, key: bytes) -> None:
        self.clear_session()
        self._key = bytearray(key)
        self._user_id = user_id
        self._username = username

    def get_key(self) -> bytes:
        if self._key is None:
            raise RuntimeError("Session key not set")
        return bytes(self._key)

    @property
    def user_id(self) -> int:
        if self._user_id is None:
            raise RuntimeError("Session user not set")
        return self._user_id

    @property
    def username(self) -> str:
        if self._username is None:
            raise RuntimeError("Session user not set")
        return self._username

    def clear_session(self) -> None:
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0
        self._key = None
        self._user_id = None
        self._username = None


session_manager = SessionManager()

