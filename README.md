# Digital Forensics Lab

[MIT License](LICENSE) · Türkçe / English

## Kayıp not / The missing note

Bir kurgu oturum kaydı UTC, dosya kayıtları UTC+3 kullanıyor. Python 3.11+ ile örneklerin SHA-256 özetlerini doğrula ve olayları ortak bir zaman çizelgesinde sırala.

Validate the SHA-256 manifest, then correlate fictional exports from two time zones. The script reads the files once and prints UTC timestamps with source lines.

```sh
python3 timeline.py
```

1. Oturum açıldıktan kaç saniye sonra ilk dosya oluştu? / How many seconds after opening the session was the first file created?
2. Yeniden adlandırılan dosyanın ilk dosya olduğunu hangi alan doğrulayabilir? / What extra field would help establish that the renamed file was the original?
3. Klasörün bir kopyasında tek bir değeri değiştir ve kopyayı `python3 timeline.py COPY` ile incele. / Edit one value in a copy and pass the copied folder as an argument.

<details><summary>Çözüm / Solution</summary>

130 saniye. Aynı dosya kimliğini içeren bir yeniden adlandırma kaydı gerekir. Değişen kopya doğrulama sırasında reddedilir. Bu kontrol, referans özetlerinin güvenilir olduğunu varsayar.

130 seconds. A rename record with a stable file identifier would help. The modified copy fails validation. The manifest must itself come from a trusted source.
</details>

## Testler / Tests

```sh
python3 -m unittest -v
```
