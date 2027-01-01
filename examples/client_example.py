"""Example Python Client SDK for Likhon Auth.

Demonstrates:
  - Automatic cross-platform HWID generation
  - /api/client/init (with force-update check)
  - /api/client/register
  - /api/client/login
  - /api/client/license (key-only auth)
  - /api/client/var (server-side global & per-user variables)
"""

import hashlib
import platform
import uuid
from typing import Optional

import httpx


def get_machine_hwid() -> str:
    """Generate a stable hardware fingerprint for the current machine."""
    raw = f"{platform.node()}-{platform.machine()}-{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest().upper()


class LikhonAuthClient:
    def __init__(
        self,
        base_url: str,
        app_name: str,
        owner_id: str,
        secret_key: str,
        version: str = "1.0",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.app_name = app_name
        self.owner_id = owner_id
        self.secret_key = secret_key
        self.version = version
        self.session_id: Optional[str] = None
        self.hwid = get_machine_hwid()
        self._http = httpx.Client(timeout=15.0)

    def _post(self, endpoint: str, payload: dict) -> dict:
        resp = self._http.post(f"{self.base_url}{endpoint}", json=payload)
        resp.raise_for_status()
        return resp.json()

    def init(self) -> dict:
        data = self._post(
            "/api/client/init",
            {
                "app_name": self.app_name,
                "owner_id": self.owner_id,
                "secret_key": self.secret_key,
                "version": self.version,
            },
        )
        if data.get("success") and data.get("info"):
            self.session_id = data["info"]["session_id"]
        return data

    def register(self, username: str, password: str, license_key: str) -> dict:
        if not self.session_id:
            raise RuntimeError("Call init() before register().")
        return self._post(
            "/api/client/register",
            {
                "session_id": self.session_id,
                "username": username,
                "password": password,
                "license_key": license_key,
                "hwid": self.hwid,
            },
        )

    def login(self, username: str, password: str) -> dict:
        if not self.session_id:
            raise RuntimeError("Call init() before login().")
        return self._post(
            "/api/client/login",
            {
                "session_id": self.session_id,
                "username": username,
                "password": password,
                "hwid": self.hwid,
            },
        )

    def license_login(self, license_key: str) -> dict:
        if not self.session_id:
            raise RuntimeError("Call init() before license_login().")
        return self._post(
            "/api/client/license",
            {
                "session_id": self.session_id,
                "license_key": license_key,
                "hwid": self.hwid,
            },
        )

    def get_var(self, var_name: Optional[str] = None) -> dict:
        if not self.session_id:
            raise RuntimeError("Call init() and authenticate before get_var().")
        return self._post(
            "/api/client/var",
            {
                "session_id": self.session_id,
                "var_name": var_name,
            },
        )


if __name__ == "__main__":
    # Replace these with your app credentials from the Likhon Auth Admin Dashboard
    auth = LikhonAuthClient(
        base_url="http://127.0.0.1:8000",
        app_name="MyApp",
        owner_id="YOUR_OWNER_ID",
        secret_key="YOUR_SECRET_KEY",
        version="1.0",
    )

    print("Initializing...")
    init_res = auth.init()
    print(init_res)
    if not init_res.get("success"):
        raise SystemExit(1)

    choice = input("\n[1] Login  [2] Register  [3] License Only: ").strip()
    if choice == "1":
        u = input("Username: ").strip()
        p = input("Password: ").strip()
        res = auth.login(u, p)
    elif choice == "2":
        u = input("Username: ").strip()
        p = input("Password: ").strip()
        k = input("License Key (LIKHON-XXXX-XXXX): ").strip()
        res = auth.register(u, p, k)
    else:
        k = input("License Key (LIKHON-XXXX-XXXX): ").strip()
        res = auth.license_login(k)

    print("\nAuth Result:", res)
    if res.get("success"):
        print("Fetching all server variables:", auth.get_var("*"))
