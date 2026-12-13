CEPESNAF INFINITY V8 - HERKESE AÇIK SUNUCU KURULUMU

Bu paket Render üzerinde herkese açık HTTPS adresi oluşturmak için hazırlandı.
Paket telefonda tek başına internete yayın yapmaz; GitHub ve Render hesabı ile dağıtım gerekir.

KURULUM:
1) ZIP içindeki app.py, requirements.txt ve render.yaml dosyalarını yeni bir GitHub deposuna yükle.
2) Render hesabına gir: https://render.com/
3) New > Blueprint seç ve GitHub deposunu bağla.
4) render.yaml dosyasını algıladığında Deploy Blueprint ile dağıtımı başlat.
5) Dağıtım bitince Render sana https://....onrender.com adresini verir.
6) Bu adrese girip ilk yönetici hesabını oluştur.

ÖNEMLİ:
- render.yaml kalıcı disk (1 GB) ve otomatik SECRET_KEY ayarlar. Diskli Render hizmeti ücretli Starter plan gerektirir.
- Ücretsiz web hizmetinde uygulama uyuyabilir; ayrıca kalıcı disk bulunmadığından işletme verileri için uygun değildir.
- Yönetici hesabının güçlü ve benzersiz parolasını kullan. Herkese açık URL, herkesin giriş ekranına ulaşabilmesi demektir; veriler giriş ve rol kontrolü arkasındadır.
- İlk yayına almadan önce yedek al; gerçek müşteri/işletme verisiyle kullanmadan önce test satışları ve yedek geri yükleme denemesi yap.
- SQLite tek sunucu/tek instance için tasarlanmıştır. Çok kullanıcılı yüksek trafikte PostgreSQL'e geçiş gerekir.

PYDROID 3'TE YEREL ÇALIŞTIRMA:
  pip install flask
  python app.py
Varsayılan adres: http://127.0.0.1:5000
