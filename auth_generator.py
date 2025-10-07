


"""
Auth log generator - Eğitim ve test amaçlı
Normal kullanıcı aktiviteleri + çesitli saldırı senaryoları üretir.
Kullanim:
python3 auth_generator.py
Üretilen dosya: auth.log
"""

import random
import datetime
from datetime import timedelta

# ---------- Ayarlar ----------
KULLANICILAR = ["alice", "bob", "admin", "service", "guest", "john", "root", "mysql"]
IP_ARALIGI = [f"192.168.1.{i}" for i in range(2, 60)] + [f"10.0.2.{i}" for i in range(15, 40)]
OUTFILE = "auth.log"

# ---------- Helper: tek satır log üret 
def log_satiri_uret():
    """Normal kullanıcı logu üretir (rastgele zaman, kullanıcı, SUCCESS/FAIL, IP)"""
    simdi = datetime.datetime.now() - timedelta(
        minutes=random.randint(0, 120),
        seconds=random.randint(0, 59)
    )
    ts = simdi.strftime("%Y-%m-%d %H:%M:%S")

    kullanici = random.choice(KULLANICILAR)

    # Admin/root biraz daha fazla FAIL olma eğiliminde (gerçekçi hedeflemeye benzetme)
    if kullanici in ["admin", "root"]:
        sonuc = random.choices(["SUCCESS", "FAIL"], weights=[1, 7])[0]
    else:
        sonuc = random.choices(["SUCCESS", "FAIL"], weights=[1, 4])[0]

    ip = random.choice(IP_ARALIGI)
    return f"{ts} {kullanici} {sonuc} {ip}"

# ---------- Saldırı senaryoları ----------
def büyük_bruteforce(ip, hedef_kullanicilar, fail_count):
    """Tek IP'den tek veya iki hedefe yoğun FAIL gönderir (yüksek risk)"""
    lines = []
    for _ in range(fail_count):
        simdi = datetime.datetime.now() - timedelta(seconds=random.randint(1, 300))
        ts = simdi.strftime("%Y-%m-%d %H:%M:%S")
        user = random.choice(hedef_kullanicilar)
        lines.append(f"{ts} {user} FAIL {ip}\n")
    return lines

def orta_seviye_saldiri(ip, hedef_kullanici, fail_count):
    """Orta büyüklükte tek hedefe saldırı (10-15 FAIL)"""
    lines = []
    for _ in range(fail_count):
        simdi = datetime.datetime.now() - timedelta(seconds=random.randint(1, 600))
        ts = simdi.strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{ts} {hedef_kullanici} FAIL {ip}\n")
    return lines

def dağıtık_saldiri(ips, hedef_kullanici, toplam_fail):
    """Farklı IP'lerden aynı kullanıcıya fazla sayıda FAIL (distributed brute)"""
    lines = []
    for _ in range(total := toplam_fail):
        simdi = datetime.datetime.now() - timedelta(seconds=random.randint(1, 600))
        ts = simdi.strftime("%Y-%m-%d %H:%M:%S")
        ip = random.choice(ips)
        lines.append(f"{ts} {hedef_kullanici} FAIL {ip}\n")
    return lines

# ---------- Ana üretim fonksiyonu 

def main(satir_sayisi=500):
    print(f"Auth log üretiliyor: {satir_sayisi} satır (normal trafik)...")
    # 1) Normal trafiği yaz (overwrite)
    with open(OUTFILE, "w", encoding="utf-8") as f:
        for i in range(satir_sayisi):
            f.write(log_satiri_uret() + "\n")
            if (i + 1) % 100 == 0:
                print(f"{i + 1} satır yazıldı...")
    print(f"✅ Normal trafik oluşturuldu: {OUTFILE}")

    # 2) Araya karısık saldırılar ekle 
    with open(OUTFILE, "a", encoding="utf-8") as f:
        # a) 2 büyük, net saldırı (yüksek risk)
        s1 = büyük_bruteforce("203.0.113.50", ["admin", "root"], fail_count=30)
        s2 = büyük_bruteforce("198.51.100.77", ["mysql"], fail_count=25)
        for line in s1 + s2:
            f.write(line)

        # b) orta seviye saldirilar
        f.writelines(orta_seviye_saldiri("203.0.113.60", "guest", 12))
        f.writelines(orta_seviye_saldiri("203.0.113.61", "bob", 10))

        # c) dağıtık (farklı IP'lerden same target)
        distrib_ips = [f"198.51.100.{i}" for i in range(10, 20)]
        f.writelines(dağıtık_saldiri(distrib_ips, "admin", 20))

    print("🚨 Saldırı senaryoları (yüksek+orta+dağıtık) eklendi.\n")

# ---------- Çalıştırma 
if __name__ == "__main__":
    main(500)
    print("Tamam. auth.log dosyasını kontrol et ve sonra detector'ı çalıştır.")






