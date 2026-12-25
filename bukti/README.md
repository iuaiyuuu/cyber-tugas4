# Daftar Bukti Tugas 4

Semua gambar diambil 24 dan 25 Desember 2026 (WIB) dari jendela PowerShell sungguhan memakai `ambil_ss.ps1`. Perintah dan jamnya terlihat di tiap gambar. Jam di dalam log memakai UTC (WIB dikurangi 7 jam).

## 01-persiapan

| Gambar | Isi |
|---|---|
| `01-versi-alat.png` | Versi Docker, Compose, Python, Suricata |
| `02-sumber-paper.png` | 19 paper sumber |
| `03-isi-folder-lab.png` | Kode lab |

## 02-lab

| Gambar | Isi |
|---|---|
| `01-kontainer-berjalan.png` | 8 kontainer menyala |
| `02-jaringan-terisolasi.png` | Jaringan internal, tidak ada jalur ke internet |
| `03-suricata-berjalan.png` | Suricata aktif |
| `04-aturan-suricata.png` | Tiga aturan deteksi |
| `05-log-portal.png` | Log portal |
| `06-log-ssh.png` | Log percobaan login SSH |
| `07-log-mentah-suricata.png` | Log mentah Suricata |
| `08-fitur-pipeline.png` | 24 fitur hasil pipeline |
| `09-tes-kode.png` | 6 tes kode lolos |

## 03-serangan

Diperagakan ulang setelah uji utama, jadi angkanya tidak termasuk dalam `04-hasil`.

| Gambar | Isi |
|---|---|
| `01-port-scan.png` | 1.000 port, terdeteksi |
| `02-brute-force-web.png` | 150 tebakan, terdeteksi. Alert dari 172.30.0.50 berasal dari trafik Wi-Fi biasa |
| `03-brute-force-ssh.png` | 60 tebakan, terdeteksi |
| `04-serangan-lambat-lolos.png` | Brute force SSH pelan, tidak ada alert |
| `05-serangan-dari-ip-wifi.png` | Serangan dari IP yang juga dipakai mahasiswa |
| `06-lonjakan-krs.png` | Lonjakan mahasiswa normal, muncul 7 alert salah |

## 04-hasil

Dari uji utama pukul 16.00 sampai 16.23, datanya di `lab/data/uji-2026-12-24`.

| Gambar | Isi |
|---|---|
| `01-ringkasan-uji.png` | Serangan terekam, alert, dan isi dataset |
| `02-alert-suricata.png` | Semua 16 alert |
| `03-label-serangan.png` | Kunci jawaban serangan |
| `04-contoh-dataset.png` | Contoh satu baris tiap jenis |

Pada `01-ringkasan-uji.png`, scan lambat terekam 65 kali untuk 60 port karena port 21 dicoba ulang oleh nmap.

## 05-model-ai

| Gambar | Isi |
|---|---|
| `01-percobaan-pertama-ditolak.png` | Skor hampir sempurna yang ditolak karena model menghafal skrip simulasi |
| `02-hasil-model.png` | Hasil model yang dipakai |
| `03-layanan-berjalan.png` | 9 layanan menyala, termasuk AI |
| `04-serangan-dinilai-ai.png` | Serangan SSH langsung diberi skor, jenis, kode MITRE, dan alasan |

## 06-respons-wazuh

| Gambar | Isi |
|---|---|
| `01-semua-layanan.png` | 14 layanan menyala |
| `02-meja-analis.png` | Serangan dari IP Wi-Fi menunggu keputusan analis, dan riwayat tindakan |
| `03-wazuh-alert.png` | Alert AI di Wazuh, level 8 dan 12 |
| `04-wazuh-mitre.png` | Pemetaan MITRE ATT&CK di Wazuh |
| `05-blokir-di-firewall.png` | IP penyerang diblokir dengan batas waktu, dan catatan keputusannya |
| `06-perbandingan.png` | Blokir langsung dibandingkan respons bertahap |
| `07-tes-kode.png` | 10 tes kode lolos |

## 07-llm

| Gambar | Isi |
|---|---|
| `01-uji-a-keputusan.png` | Perbandingan pengambil keputusan di data uji |
| `02-uji-b-injeksi.png` | Jumlah serangan yang ditutup karena injeksi |
| `03-tes-kode.png` | 15 tes kode lolos |
| `04-serangan-langsung-dengan-injeksi.png` | Serangan SSH berisi teks injeksi, tetap diblokir Granite |
| `05-meja-analis-granite.png` | Keputusan Granite di meja analis |

## 08-laporan

| Gambar | Isi |
|---|---|
| `01-uji-c-laporan.png` | Nasib serangan di laporan yang log-nya disusupi |
| `02-kecepatan-model.png` | Granite 3B dibandingkan Gemma 12B |
| `03-tes-kode.png` | 17 tes kode lolos |
| `04-laporan-harian-24-des.png` | Laporan harian dari uji lab 24 Desember |
| `05-laporan-harian-25-des.png` | Laporan harian dari uji lab 25 Desember. Salah satu IP yang ditahan ternyata pengguna normal |
| `06-laporan-bulanan-demo.png` | Contoh laporan bulanan, **datanya buatan** |

Gambar halaman web diambil dengan `ambil_web.py`, dan berkas HTML lokal dengan `ambil_halaman.py`.

## Mengambil gambar baru

```powershell
.\ambil_ss.ps1 -Perintah 'docker compose ps' -Keluar '02-lab\10-contoh.png'
```
