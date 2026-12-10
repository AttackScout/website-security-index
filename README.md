# Website Security Index

[![Daily measurement](https://github.com/AttackScout/website-security-index/actions/workflows/daily.yml/badge.svg)](https://github.com/AttackScout/website-security-index/actions/workflows/daily.yml)
[![Domain grade by AttackScout](https://attackscout.com/api/v1/grade/attackscout.com.svg)](https://attackscout.com/d/attackscout.com?src=badge&utm_source=github-readme&utm_medium=readme&utm_campaign=website-security-index)

**See also:** [Pathly](https://pathlyhq.com/?utm_source=github-readme&utm_medium=readme&utm_campaign=website-security-index), checkout and user-journey monitoring for online shops.

How many of the 1,000 most popular domains use the basic protections anyone can check from the outside: DMARC `p=reject`, HSTS, Content-Security-Policy, TLS 1.3 and `security.txt`. Measured every day, published as aggregates only.

![Share of the 1,000 most popular domains with each protection, per day](chart.svg)

## Latest figures

<!-- latest:start -->
| Measure | Share |
|---|---|
| DMARC record published | 73.0% |
| DMARC policy p=reject | 43.8% |
| SPF record published | 75.7% |
| Home page answers over HTTPS | 65.0% |
| HSTS header (of HTTPS sites) | 62.6% |
| Content-Security-Policy (of HTTPS sites) | 46.8% |
| TLS 1.3 negotiated (of HTTPS sites) | 82.6% |
| security.txt served (of HTTPS sites) | 30.0% |

Last run: 2026-12-09, 1000 domains, 650 answering over HTTPS.
<!-- latest:end -->

Full daily series: [`data/history.csv`](data/history.csv). Latest run: [`data/latest.json`](data/latest.json).

## Method

- **Panel.** The top 1,000 domains of a fixed [Tranco](https://tranco-list.eu) list, written with its list ID at the top of [`data/panel.txt`](data/panel.txt). The panel does not change from day to day, so the trend compares like with like.
- **Requests.** Per domain and per day, at most: two DNS TXT lookups (`_dmarc.<domain>` and `<domain>`), one `HEAD` on `https://<domain>/` following up to three redirects, and one `HEAD` on `/.well-known/security.txt`. No page body is downloaded, nothing is crawled, nothing is tested beyond what a browser does on its first request.
- **Measures.** DMARC and SPF are shares of all panel domains. HSTS, CSP, TLS 1.3 and `security.txt` are shares of the domains whose home page answered over HTTPS, since many popular domains are APIs or CDNs without a website.

| Measure | Counted when |
|---|---|
| DMARC record published | `_dmarc` has a TXT record starting with `v=DMARC1` |
| DMARC policy p=reject | that record has `p=reject` |
| SPF record published | the domain has a TXT record starting with `v=spf1` |
| Home page answers over HTTPS | `HEAD /` gets a status below 500 over a trusted TLS connection |
| HSTS header | `Strict-Transport-Security` with `max-age` above 0 on the final response |
| Content-Security-Policy | the header is present on the final response (report-only does not count) |
| TLS 1.3 negotiated | the first TLS connection to the domain negotiated TLS 1.3 |
| security.txt served | `HEAD /.well-known/security.txt` answers 200 with `text/plain` |

## What is not published

No per-domain result is written to this repository, its history or its logs. The index exists to show how the Web as a whole is doing, not to point at a weak site.

## Use and citation

Data under [CC BY 4.0](LICENSE-DATA), code under [MIT](LICENSE). Please cite as: *Website Security Index, AttackScout, https://github.com/AttackScout/website-security-index*, with the date of the figure.

To check one site of your own the same way, see [attackscout-check](https://github.com/AttackScout/attackscout-check) for CI, or the [AttackScout](https://attackscout.com/en?utm_source=github&utm_medium=repo&utm_campaign=website-security-index) public audit.

## Run it yourself

```sh
pip install dnspython
python scripts/measure.py --panel data/panel.txt
python scripts/render.py
```

Opt out: open an issue, and the domain is dropped from the panel at the next rebuild.
