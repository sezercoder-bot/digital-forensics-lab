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

## Rust ile ön kontrol / Rust preflight

Rust aracı her CSV dosyasını akış hâlinde okur. Listede olmayan CSV dosyalarını ve değişen içerikleri işaretler. Başarılı denetimden sonra Python zaman çizelgesini üretir.

Run from the project root on a stable local copy with a trusted manifest. Rust checks regular files against the manifest and flags extra CSVs in the top directory. Python independently verifies the listed bytes it parses. Keep the copy unchanged during both steps.

~~~sh
cargo test --locked
cargo run --locked -- case-01 && python3 timeline.py case-01
~~~

Output columns are status, byte count and file name. Exit 0 means all checks passed, 3 flags changed or unlisted CSVs, 1 indicates invalid or unreadable input, and 2 indicates incorrect usage.

## Olay aralıkları / Time gaps

~~~sh
python3 timeline.py case-01 --json --hide-items
~~~

Örnekteki dört olay 483 saniyeye yayılır. En uzun ara 231 saniyedir. Her satırın kaynağını ve UTC zamanını raporda görebilirsin.

The JSON includes seconds since the first event and since the previous event. Use --hide-items to omit the item field. Source file names and action labels remain visible, so review the output before sharing.

## Etkinlik kümeleri / Activity sessions

~~~sh
python3 timeline.py case-01 --sessions 130
python3 -m unittest test_sessions
~~~

Özet, doğrulanmış olayları aradaki boşluk 130 saniyeyi geçtiğinde ayırır. Örnekte 231 saniyelik kesinti iki grup oluşturur. Her grubun ilk ve son kaynak satırına dönerek kontrol edebilirsin.

The grouped JSON retains UTC boundaries, action counts and source references while omitting item values. Equal gaps stay together. A quiet interval in the records does not establish user inactivity.
