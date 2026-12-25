"""Server SSH tiruan. Handshake SSH asli, tetapi tidak menyediakan shell atau akses berkas."""
import asyncio
import hmac
import json

import asyncssh

from layanan.log_json import catat

AKUN = json.load(open("/app/akun_fiktif.json", encoding="utf-8"))["ssh"]


class Server(asyncssh.SSHServer):
    def connection_made(self, conn):
        self.ip = conn.get_extra_info("peername")[0]

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        berhasil = hmac.compare_digest(AKUN.get(username, "\0").encode(), password.encode())
        catat("ssh.jsonl", jenis="login", ip=self.ip, username=username, berhasil=berhasil)
        return berhasil


async def sesi(proses):
    proses.stdout.write("Server admin tiruan. Tidak ada perintah yang dijalankan.\n")
    proses.exit(0)


async def main():
    kunci = asyncssh.generate_private_key("ssh-ed25519")
    await asyncssh.create_server(Server, "0.0.0.0", 22, server_host_keys=[kunci], process_factory=sesi)
    print("SSH tiruan siap di port 22")
    await asyncio.Event().wait()


asyncio.run(main())
