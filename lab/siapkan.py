"""Membuat token dan sertifikat untuk Wazuh. Jalankan sekali sebelum lab dinyalakan pertama kali."""
import secrets
import subprocess
from pathlib import Path

LAB = Path(__file__).parent
RAHASIA = LAB / "rahasia"
BUAT = r"""set -e; cd /k; umask 022
S='/C=US/L=California/O=Wazuh/OU=Wazuh'
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "$S/CN=lab-ca" -keyout ca.key -out root-ca.pem
for n in admin wazuh.indexer wazuh.manager wazuh.dashboard; do
  openssl req -newkey rsa:2048 -nodes -subj "$S/CN=$n" -keyout $n-key.pem -out $n.csr
  printf 'subjectAltName=DNS:%s,DNS:localhost\n' $n > ext
  openssl x509 -req -in $n.csr -CA root-ca.pem -CAkey ca.key -CAcreateserial -days 825 -extfile ext -out $n.pem
done
rm -f *.csr ext *.srl ca.key
chmod 644 *.pem  # indexer dan dashboard tidak berjalan sebagai root"""


def main():
    sertifikat = RAHASIA / "sertifikat"
    sertifikat.mkdir(parents=True, exist_ok=True)
    if not (sertifikat / "wazuh.dashboard.pem").exists():
        subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{sertifikat}:/k", "--entrypoint", "sh",
                        "wazuh/wazuh-manager:4.14.12", "-c", BUAT], check=True, stderr=subprocess.DEVNULL)
    token = RAHASIA / "token"
    if not token.exists():
        token.write_text(secrets.token_urlsafe(32))
    templat = (LAB / "wazuh" / "ossec.conf.templat").read_text(encoding="utf-8")
    (RAHASIA / "ossec.conf").write_text(templat.replace("@TOKEN@", token.read_text()), encoding="utf-8", newline="\n")
    for berkas in ("olahan/skor.jsonl", "suricata/eve.json"):
        jalur = LAB / "data" / berkas
        jalur.parent.mkdir(parents=True, exist_ok=True)
        jalur.touch()
    print("Siap. Nyalakan dengan: docker compose up -d --build")


main()
