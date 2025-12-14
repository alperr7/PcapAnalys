 # PCAP Analyzer (MAC/IP listing, ARP poisoning and port scan detection)

 Bu araç, Scapy kullanarak bir PCAP dosyasını analiz eder:

 - Benzersiz MAC adresleri ve IP adreslerini listeler
 - ARP poisoning göstergelerini tespit eder (aynı IP için birden fazla MAC, gratuitous ARP sayısı vb.)
 - TCP/UDP port tarama davranışını zaman penceresi içinde tespit eder

 ## Kurulum

 1) Python 3.9+ önerilir.
 2) Bağımlılıkları yükleyin:

 ```bash
 pip install -r requirements.txt
 ```

 ## Kullanım

 ```bash
 python analyze_pcap.py --pcap C:\path\to\capture.pcap
 ```

 JSON çıktı almak için:

 ```bash
 python analyze_pcap.py --pcap C:\path\to\capture.pcap --json
 ```

 Zaman penceresi ve eşikleri ayarlamak için:

 ```bash
 python analyze_pcap.py --pcap C:\path\to\capture.pcap --window 5 --threshold 20 --overall 100
 ```

 - `--window`: Saniye cinsinden port tarama pencere süresi
 - `--threshold`: Bir pencere içinde eşik (farklı hedef port sayısı)
 - `--overall`: Genel toplam benzersiz port sayısı eşiği

 ## Çıktı

 Metin çıktısı:

 - Benzersiz MAC adresleri
 - Benzersiz IP adresleri
 - ARP poisoning göstergeleri
 - Port tarama göstergeleri (TCP/UDP)

 JSON çıktısı aynı bilgileri makine dostu formatta verir.

 ## Notlar ve Sınırlamalar

 - ARP poisoning tespiti basit sezgisel kurallara dayanır; kesin tespit için ek bağlam gerekebilir.
 - Port tarama tespiti, belirli bir zaman penceresinde çok sayıda farklı hedef port denemesine dayanır; eşikleri trafiğin yapısına göre ayarlayın.
 - PyShark/TShark gerekmez; Scapy ile çevrimdışı PCAP okunur.




