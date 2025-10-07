Brute‑Force Detector 
Kimlik doğrulama (auth) loglarını analiz edip IP‑/user‑bazlı brute‑force girisimlerini tespit eden basit ama gerçekçi bir PoC



Ne Yapıyor?
Bu proje SOC (Security Operations Center) ortamlarında kullanılan brute‑force tespit mantığını basitlestirilmiş şekilde uygular:

Log Üretimi: Gerçekçi auth log'ları oluşturur (normal trafik ve saldırı senaryoları)
Analiz: Sliding‑window algoritmasıyla şüpheli aktiviteleri tespit eder
Risk Değerlendirmesi: Her uyarıya 0‑100 arası risk skoru atar.


Dosyalar
text
├── auth_generator.py       # Sahte log üretici
├── bruteforce_detector.py  # Ana tespit motoru
├── requirements.txt        # Bağımlılıklar
├── auth.log               # Örnek log çıktısı
└── bruteforce_report.csv  # Tespit raporu



Risk Seviyeleri:

0‑19: DÜŞÜK 🟢 (Normal kullanıcı)
20‑49: ORTA 🟡 (İzle)
50‑79: YÜKSEK 🟠 (Şüpheli)
80‑100: KRİTİK 🔴 (Saldırı)




False Positive Önleme Yöntemlerim:

Recent success kontrolü
# Kullanıcı son 5 dakikada başarılı giriş yaptı mı?
if target_type == "user" and had_recent_success(df, key, 5):
    score = max(0, score - 20)
    
    
Whitelist yönetimi
# Güvenilir IP ve kullanıcıları tamamen analiz dışı bırak
WHITELIST_IPS = {"127.0.0.1", "192.168.1.1"}      # Local IP'ler
WHITELIST_USERS = {"service-account"}             # Servis hesapları


Zaman bazlı davranış analizi
# Gece saatleri daha şüpheli
if first_seen and (first_seen.hour < 6 or first_seen.hour > 22):
    score += 10
    


Geliştirici: Rabia Özcan
