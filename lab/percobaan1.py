"""Hasil percobaan pertama yang ditolak karena model menghafal skrip simulasi."""
import json

m = json.load(open('hasil/metrik-percobaan-1.json'))
for bagian in ('uji', 'validasi_silang'):
    a = m[bagian]['random_forest']['ambang_0.5']
    print(f"{bagian:<16} recall {a['recall']:.1%}  alarm salah {a['alarm_salah']:.1%}")
