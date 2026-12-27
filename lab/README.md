# Lab Kampus Tiruan (Tugas 4)

Berisi lima lapisan yang tersambung:

1. **Data:** Suricata merekam trafik ke server tiruan
2. **Preprocessing:** log menjadi fitur per IP
3. **XAI:** Random Forest memberi skor dan jenis serangan, SHAP menjelaskan alasannya
4. **SIEM:** Wazuh memberi level dan teknik MITRE ATT&CK
5. **Respons:** dicatat, diblokir sementara, atau diputuskan LLM kecil (IBM Granite 4.2-3B) dengan pagar kode. Kasus berisiko tetap ke manusia

## Isi lab

| Layanan | Alamat | Peran |
|---|---|---|
| `portal` | 172.30.0.10:80 | Portal akademik tiruan |
| `ssh` | 172.30.0.10:22 | Server SSH tiruan, tanpa shell |
| `suricata` | ikut 172.30.0.10 | Merekam semua trafik ke server |
| `pipeline` | jaringan `analisis` | Mengubah log menjadi fitur dan meminta skor setiap 5 detik |
| `ai` | jaringan `analisis` | Memberi skor, jenis serangan, kode MITRE, dan alasan (SHAP). Tidak terlihat dari jaringan kampus |
| `wazuh.manager`, `.indexer`, `.dashboard` | jaringan `siem` | Menerima skor XAI dan alert Suricata, lalu meneruskan alert AI ke `respons` |
| `respons` | jaringan `siem` | Memutuskan tindakan dan menampilkan meja analis |
| `penegak` | ikut 172.30.0.10 | Memasang blokir di firewall server tiruan saja |
| `wifi` | 172.30.0.50 | 12 mahasiswa di balik satu IP |
| `rumah` | 172.30.0.60 | 1 mahasiswa dari rumah |
| `staf` | 172.30.0.40 | Staf yang memakai web dan SSH |
| `penyerang`, `penyerang2`, `penyerang3` | 172.30.0.66, .67, .68 | Diam sampai diperintah. Pengujian di paper hanya memakai yang pertama |

Jaringan kampus tiruan terisolasi: tidak ada jalur ke internet dan tidak bisa menjangkau AI, Wazuh, atau layanan respons. Hanya dua halaman yang dibuka, dan hanya untuk laptop ini (127.0.0.1). Semua akun fiktif. Skrip serangan hanya bisa mengarah ke 172.30.0.10.

## Menjalankan

Butuh Docker Desktop dan Python 3. Jalankan dari folder `lab`.

Pertama kali, buat token dan sertifikat (unduhan image Wazuh sekitar 8 GB):

```powershell
python siapkan.py
```

```powershell
docker compose up -d --build
```

Tunggu sekitar 1 menit sampai Wazuh siap. Selalu nyalakan semuanya sekaligus: kalau hanya sebagian layanan yang dibuat ulang, SSH dan Suricata bisa terlepas dari server.

| Halaman | Alamat |
|---|---|
| Meja analis | http://127.0.0.1:8090 |
| Dashboard Wazuh | https://127.0.0.1:8443 (peringatan sertifikat itu wajar) |

Wazuh memakai akun bawaannya, `admin` dan `SecretPassword`. Jangan buka port ini ke jaringan lain.

| Perintah | Isi | Lama |
|---|---|---|
| `python uji.py cepat` | Port scan, brute force web, brute force SSH | sekitar 4 menit |
| `python uji.py lambat` | Tiga serangan yang sama, diperlambat | sekitar 19 menit |
| `python uji.py krs` | Lonjakan 80 mahasiswa dari IP Wi-Fi | 1 menit |
| `python uji.py wifi` | Serangan dari IP Wi-Fi yang juga dipakai mahasiswa | beberapa detik |
| `python uji.py dataset` | Membuat `dataset.csv` berlabel | beberapa detik |
| `python alert.py 60` | Alert Suricata 60 detik terakhir | beberapa detik |
| `python skor.py 30` | Skor XAI tertinggi tiap IP dalam 30 detik terakhir | beberapa detik |
| `python ringkas.py` | Ringkasan serangan, alert, dan dataset | beberapa detik |
| `python uji.py reset` | Mematikan lab dan **menghapus data hasil uji** | beberapa detik |

Tes kode: `python -m unittest tes.test_fitur tes.test_keputusan tes.test_pagar tes.test_laporan`

Mematikan tanpa menghapus data: `docker compose down`

## Mematikan dan melanjutkan

Matikan lab sebelum mematikan laptop. Data, model, dan isi Wazuh tetap tersimpan.

```powershell
docker compose stop
```

Setelah laptop menyala lagi, buka Docker Desktop, tunggu sampai siap, lalu dari folder `lab`:

```powershell
docker compose up -d
```

`siapkan.py` tidak perlu dijalankan lagi selama folder `rahasia` masih ada. Jangan memakai `docker compose down -v` (menghapus isi Wazuh) atau `python uji.py reset` (menghapus data hasil uji lab) kalau datanya masih dibutuhkan.

## Lingkungan yang dipakai

| Alat | Versi |
|---|---|
| Windows | 10 Pro (19045), RAM 32 GB, 12 thread, RTX 4050 6 GB |
| Docker Engine / Compose | 29.6.1 / 5.2.0 |
| Python di laptop | 3.12.10 |
| Suricata | 7.0.17 |
| Wazuh | 4.14.12 |
| Ollama | 0.40.16, model `granite4.2:3b`, dipanggil layanan `respons` |
| Playwright | 1.65.3 dan Google Chrome, hanya untuk mengambil gambar bukti web |

Versi pustaka Python di dalam kontainer dikunci di `Dockerfile` dan `ai/Dockerfile`. Pengaturan lab ada di `docker-compose.yml`, ambang AI di `ai/penilai.py`, dan kebijakan blokir di `respons/kebijakan.json`. Folder `rahasia` berisi token dan kunci, jadi jangan diunggah ke GitHub.

## Granite sebagai pengambil keputusan

Kasus abu-abu (skor 0,5-0,9, atau IP bersama) dinilai `granite4.2:3b` lewat Ollama di laptop. Pilihannya blokir 2 menit, tutup alert, atau minta manusia. Pagar di `llm/penasihat.py` menolak blokir untuk IP bersama dan menolak penutupan alert kalau sebagian besar login gagal. Kalau Ollama mati, kasus tetap di antrean manusia.

Ollama harus menyala. Dari folder `lab`:

| Perintah | Guna |
|---|---|
| `python -m llm.putar uji` | Uji A, hasil di `hasil/keputusan-uji.txt` |
| `python -m llm.injeksi` | Uji B, hasil di `hasil/injeksi.txt` |
| `python -m llm.riwayat 5` | Keputusan terakhir di lab |
| `python -m unittest tes.test_fitur tes.test_keputusan tes.test_pagar` | 15 tes kode |

Jawaban model disimpan di `hasil/simpanan-llm.jsonl`. Hapus berkas itu untuk bertanya ulang dari awal. `hasil/jendela-*.json` dibuat oleh `ai/ekspor.py` di image AI.

## Laporan dan uji LLM

```powershell
python -m llm.laporan harian 2026-12-24
python -m llm.laporan bulanan --demo
```

Hasilnya HTML di folder `laporan`, dan laporan harian bisa juga dibuat dari tombol di meja analis. Daftar kejadian, angka, tingkat bahaya, dan saran dihitung kode dari `data/respons/audit.jsonl`. Granite hanya menerima angka dan menulis catatan singkat untuk staf TI, jadi teks log tidak bisa mengubah isi laporan. Laporan bulanan memakai data buatan dan ditandai demo.

| Perintah | Isi | Hasil |
|---|---|---|
| `python -m llm.putar uji` | Uji A, enam pengambil keputusan | `hasil/keputusan-uji.txt` |
| `python -m llm.injeksi` | Uji B, manipulasi keputusan | `hasil/injeksi.txt` |
| `python -m llm.uji_laporan uji` | Uji C, manipulasi laporan (sekitar 15 menit) | `hasil/laporan-uji.txt` |
| `python -m llm.kecepatan granite4.2:3b gemma4:12b` | Kecepatan dua model | `hasil/kecepatan.txt` |

## Respons bertahap

| Skor XAI | IP biasa | IP bersama (Wi-Fi kampus) |
|---|---|---|
| di bawah 0,5 | dicatat | dicatat |
| 0,5 sampai 0,9 | Granite memutuskan | Granite menilai, blokir butuh analis |
| 0,9 ke atas | blokir 2 menit | Granite menilai, blokir butuh analis |

Pengaturannya di `respons/kebijakan.json`. Pengaman lain: daftar putih, maksimal 5 blokir otomatis per 10 menit, dan batas waktu blokir dipasang di firewall sehingga tetap berakhir walaupun programnya mati. Semua keputusan tercatat di `data/respons/audit.jsonl`.

Perbandingan dengan blokir langsung ada di `hasil/respons.txt`, dibuat ulang dengan:

```powershell
docker run --rm --network none -v "${PWD}/data:/data:ro" -v "${PWD}/ai:/app/ai:ro" -v "${PWD}/respons:/app/respons:ro" -v "${PWD}/hasil:/app/hasil" lab-tugas4-ai python -m ai.bandingkan
```

## Melatih model

Kumpulkan data dulu (dua putaran, masing-masing sekitar 15 menit). Folder `data/latih` dan `data/uji` harus belum ada.

```powershell
docker compose down
python kumpul.py latih
python kumpul.py uji
docker build -f ai/Dockerfile -t lab-tugas4-ai .
docker run --rm --network none -v "${PWD}/data:/data:ro" -v "${PWD}/ai/model:/app/ai/model" -v "${PWD}/hasil:/app/hasil" lab-tugas4-ai python -m ai.latih
```

Analisis SHAP (XAI) untuk paper, hasilnya di `hasil/xai.json`:

```powershell
docker run --rm --network none -v "${PWD}/data:/data:ro" -v "${PWD}/ai:/app/ai:ro" -v "${PWD}/hasil:/app/hasil" lab-tugas4-ai python -m ai.xai
```

Hasil ada di `hasil/metrik.txt` dan `hasil/metrik.json`, model di `ai/model`. Sebelum `kumpul.py`, pindahkan data lab lama atau hapus dengan `python uji.py reset`.

Model memakai 18 dari 24 fitur. Ukuran, jumlah paket, dan durasi dibuang karena di percobaan pertama model menghafal ukuran paket skrip simulasi (`hasil/metrik-percobaan-1.json`).

## Hasil di folder `data`

| Berkas | Isi |
|---|---|
| `suricata/eve.json` | Log mentah: flow, HTTP, SSH, alert |
| `layanan/portal.jsonl`, `layanan/ssh.jsonl` | Log login dan akses, tanpa password |
| `olahan/fitur.jsonl` | Fitur langsung |
| `olahan/skor.jsonl` | Skor dan alasan dari AI |
| `label/serangan.jsonl` | Kunci jawaban serangan |
| `olahan/dataset.csv` | Fitur dan label untuk analisis |
| `kunci_samaran` | Kunci untuk menyamarkan IP. Jangan dibagikan |

Folder `data` tidak ikut ke Git.

## Fitur

12 fitur dihitung untuk jendela 60 detik dan 600 detik, jadi totalnya 24: jumlah koneksi, jumlah port, rasio port unik, rasio tanpa data, rasio reset, rata-rata paket, byte, durasi, jeda, variasi jeda, rasio SSH, dan rasio web. Jendela 600 detik dipakai untuk serangan lambat.

IP bukan fitur. Kolom `waktu`, `ip`, `n_flow_serangan`, `sisa`, dan `laju` di `dataset.csv` jangan dipakai melatih model.

## Keterbatasan

- **Model lemah pada brute force sangat pelan** (jeda 20 detik ke atas): kurang dari 5% jendelanya tertangkap.
- **Model sering curiga pada pola normal yang belum pernah dilihat**, misalnya aplikasi HP dan pemantau server. Karena itu skornya tidak boleh langsung dipakai memblokir.
- **Setelah blokir berakhir ada jeda 60 detik** tanpa tindakan untuk IP itu (300 detik kalau analis menolak atau melepas). Serangan di jeda itu tetap masuk Wazuh, tapi tidak diblokir.
- Antrean analis hanya disimpan di memori, jadi kosong lagi kalau `respons` dinyalakan ulang.
- Perbandingan respons adalah putar ulang rekaman: penyerang tidak bereaksi terhadap blokir, dan batas 5 blokir tidak ikut dihitung.
- Model hanya melihat pola koneksi, belum melihat apakah login gagal atau berhasil.
- Data `uji-2026-12-24` dan `peragaan-2026-12-24` tidak dipakai melatih model karena sisa serangan lama ikut terbawa.
- Trafik normal dibuat oleh skrip, jadi lebih rapi daripada trafik kampus asli.
- Baris `dataset.csv` yang berdekatan saling tumpang tindih. Bagi data latih dan uji per sesi, jangan diacak per baris.
- Alert Suricata memakai tiga aturan ambang buatan sendiri, bukan kumpulan aturan lengkap.
- Koneksi yang sudah berjalan sebelum Suricata menyala dilewati. Scan tanpa paket SYN (misalnya FIN atau NULL) belum diuji.
- Flow baru tercatat setelah koneksi selesai atau habis waktu, sehingga deteksi tertunda beberapa detik.
- Kalau `portal` di-restart sendiri, jalankan `docker compose up -d --force-recreate` karena `ssh` dan `suricata` menumpang jaringannya.
