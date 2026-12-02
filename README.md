# tr-geo-seo-audit

**Türkçe ve çok dilli web siteleri için sıfır bağımlılıklı Python 3.10+ SEO, GEO ve AEO teknik denetim aracı.**

*Zero-dependency Python 3.10+ CLI for technical SEO, Generative Engine Optimization (GEO), and Answer Engine Optimization (AEO) audits.*

---

## Türkçe Özet

`tr-geo-seo-audit`, herhangi bir kamuya açık web sitesinin arama motorları ve yapay zekâ yanıt motorları tarafından doğru taranıp anlaşılabildiğini tek komutla ölçer. Harici paket kurulumu gerektirmez; yalnızca Python standart kütüphanesiyle çalışır.

Denetlenen sinyaller:
- **`robots.txt`**: `Googlebot`, `Bingbot`, `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended` izin kuralları ve `Sitemap:` satırları
- **`sitemap.xml`**: `urlset` ve `sitemapindex` ayrıştırma, URL sayısı ve `lastmod` dağılımı
- **`/llms.txt` ve `/llms-full.txt`**: erişim durumu, HTML geri dönüş (SPA fallback) tespiti, H1/özet/bağlantı sayısı
- **Sayfa meta ve başlıkları**: `<title>` (30-60 karakter), `<meta name="description">` (70-160 karakter), `<html lang>`, `noindex` kontrolü, `H1` tekilliği, soru biçimli `H2` (Türkçe ve İngilizce kalıplar)
- **`canonical` ve `hreflang`**: tekillik, kendi adresine işaret (`self-canonical`), `x-default` ve karşılıklı dil referansı kontrolü
- **JSON-LD yapılandırılmış veri**: `@graph` dâhil yapısal JSON ayrıştırma + bağımsız düzenli ifade (regex) çapraz doğrulaması, geçersiz blok sayısı, `FAQPage` soru sayısı ve `Article`/`BlogPosting` yazar/tarih alanları
- **SSRF koruması**: yalnızca `http`/`https`, yerel ve özel IPv4/IPv6 blokları ile iç alan adlarının engellenmesi, her yönlendirme adımında DNS doğrulaması

İlgili kaynaklar:
- Araştırma raporu: [İstanbul İşletmeleri Dijital Olgunluk Raporu 2026](https://altai.digital/raporlar/istanbul-isletmeleri-dijital-olgunluk-2026)
- Ücretsiz kapsamlı web denetimi: [ALTAI SEO, GEO ve AEO Site Testi](https://altai.digital/seo-geo-aeo-testi)

---

## English Summary

`tr-geo-seo-audit` is a lightweight, zero-dependency Python 3.10+ CLI and library designed to audit websites for traditional search engines and AI answer engines (ChatGPT Search, Claude, Perplexity, Google AI Overviews).

It checks:
- `robots.txt` rules for search and AI crawlers (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `Googlebot`, `Bingbot`)
- `sitemap.xml` (`urlset` and `sitemapindex`, URL counts, `lastmod` distribution)
- `/llms.txt` and `/llms-full.txt` availability with HTML fallback detection
- On-page metadata (`title`, `meta description`, `meta robots`, `X-Robots-Tag`, `html lang`), heading hierarchy (`H1`, question-style `H2`), `canonical`, `hreflang` (`x-default` and self-reference), Open Graph, image `alt` coverage, and JSON-LD `@type` extraction with an independent regex cross-check.

---

## Kurulum ve Kullanım / Usage

Doğrudan modül olarak çalıştırın (kurulum gerektirmez):

```bash
python3 -m tr_geo_seo_audit https://altai.digital
```

Makine okunur JSON çıktısı:

```bash
python3 -m tr_geo_seo_audit https://altai.digital --json
```

CI kapısı (puan eşiğin altındaysa çıkış kodu `1` döner):

```bash
python3 -m tr_geo_seo_audit https://altai.digital --min-score 80
```

Editable paket kurulumu (opsiyonel):

```bash
pip install -e .
tr-geo-seo-audit https://altai.digital --json
```

### Python API

```python
from tr_geo_seo_audit import audit_url

report = audit_url("https://altai.digital", timeout=10.0)
print(report["score"], report["grade"], report["page"]["json_ld"]["types"])
```

---

## Testler / Running Tests

```bash
python3 -m unittest discover -s tests
```

## Lisans / License

MIT © 2026 [ALTAI Digital](https://altai.digital)
