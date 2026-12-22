<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="CloudMCP Arsenal">
  </picture>
</p>
<!-- /logo -->

# CloudMCP Arsenal

Two small Python servers with twelve cloud security tools. One shows what an outsider sees of a cloud account, and the other answers with the steps to close what was left open. Both use the standard library only.

[![The project page: a finding of the recon server on one side and the answer of the defence server on the other](docs/about/shot-en.webp)](https://siteq8.github.io/CloudMCP-Arsenal/)

The recon tools contact real addresses. Use them only on accounts and domains you own or have written permission to test.

## Run it

Python 3.9 or later is enough. `cloud_dns_provider` also needs the `dig` command. A server keeps its window, so start the second one in another.

```bash
git clone https://github.com/SiteQ8/CloudMCP-Arsenal.git
cd CloudMCP-Arsenal

python3 scripts/mcp-servers/cloud_recon_server.py      # port 9090, change it with --port
python3 scripts/defenses/cloud_defense_server.py       # port 9091
```

Ask a server for its tools, then call one:

```bash
curl http://localhost:9091 -d '{"method":"tools/list"}'

curl http://localhost:9091 -d '{
  "method": "tools/call",
  "params": {
    "name": "defense_containment",
    "arguments": {"threat_type": "exposed_bucket", "target_resource": "your-bucket"}
  }
}'
```

## The recon server

| Tool | What it does | ATT&CK |
|---|---|---|
| `cloud_s3_enum` | Asks whether an S3 bucket exists, whether it lists its files, and whether six sensitive file names can be read | T1530 |
| `cloud_metadata` | Asks the metadata addresses of AWS, Google Cloud, Azure and DigitalOcean from the machine the server runs on | T1552.005 |
| `cloud_cert_transparency` | Searches crt.sh for names under a domain, and marks those that point to a cloud service | T1596.003 |
| `cloud_waf_detect` | Reads the headers of a page for signs of seven firewalls and content networks | T1590.006 |
| `cloud_dns_provider` | Reads the A, NS, CNAME and MX records of a domain and names the provider behind them | T1590.002 |
| `cloud_iam_misconfig` | Returns a checklist of 12 identity settings, each with its severity | T1078 |
| `cloud_attack_playbook` | Returns the six phases of a cloud attack with their ATT&CK numbers, and a risk level taken from the findings you pass to it, or `MEDIUM` when you pass none | |

## The defence server

| Tool | What it does |
|---|---|
| `defense_containment` | Returns the containment steps for `exposed_bucket`, `compromised_credentials` or `ssrf_metadata`, with an AWS command beside those that have one |
| `defense_anomaly` | Scores a list of events from 0 to 100 on their volume, their spread, their order and their regions |
| `defense_rate_limit` | Names the traffic behind a number of requests per minute, from a person to a flood, and suggests a limit |
| `defense_deception` | Describes five decoys, such as a false key and a bucket with a tempting name, and the alert each one raises |
| `defense_cis_cloud` | Returns a short list of checks after the CIS benchmark of a provider: eight for `AWS`, six for `Azure` and six for Google Cloud, which it calls `GCP` |

Nothing here changes an account. The steps come back as text, for a person to carry out, and a step marked `auto` is one that a script could do.

## Limits

- Each server listens on this machine only, and refuses requests that come from another website. It asks for no password, so open it to other machines with `--host` only where nobody else can reach the port.
- MCP is the Model Context Protocol, by which a language model calls tools. The servers answer two of its methods, `tools/list` and `tools/call`, as plain JSON over HTTP. A client that expects the full handshake needs a small bridge.
- `cloud_metadata` looks at the machine it runs on. It does not test another application.
- The commands are for the AWS command line. What the tool cannot know, such as your account number or the bucket that receives the logs, stays in capitals and is listed beside the command under `fill_in`.
- The usual session that `defense_anomaly` compares with, 50 requests an hour across five addresses, is a starting value in the code. Change it to match your own traffic.
- The CIS checks are numbered by the tool, because the numbers of the benchmark change from one edition to the next. Take the official number from the edition you follow.

Prepared for the SANS Cloud Exchange Summit 2026.

## Work on it

`python3 -m unittest discover tests` reads the commands of the defence server and runs none of them. It also compares the answer printed on the page with the one the server gives.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

CloudMCP Arsenal is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Cloud providers change their commands and default settings often, so the steps are corrected in the defence server before the book carries them into the cloud chapter. It adds:

- Twelve checks of identity and access in the cloud (chapter 6, Identity, Access and National Digital Identity)
- A public bucket, from the moment it is found to the commands that close it (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- The phases of a cloud attack by their ATT&CK numbers, to ask which of them monitoring would see (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- A plain example of how a language model calls a tool on a server (chapter 22, Emerging Technologies)

The [About page](https://siteq8.github.io/CloudMCP-Arsenal/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;CloudMCP Arsenal خادمان صغيران فيهما 12 أداة، يبين الأول ما يراه الغريب من حسابك السحابي، ويجيب الثاني بخطوات إغلاق ما انكشف منه.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

يبدل مزودو السحابة أوامرهم وإعداداتهم الافتراضية كثيرا، فتصحح الخطوات في خادم الدفاع قبل أن ينقلها الكتاب إلى فصل السحابة.

- 12 بندا لمراجعة الهوية والصلاحيات في السحابة (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- مخزن سحابي مكشوف، من اكتشافه إلى أوامر إغلاقه (الفصل 10، أمن الحوسبة السحابية)
- مراحل الهجوم على السحابة بأرقامها في MITRE ATT&CK، ليعرف القارئ أيها تراه المراقبة (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- مثال بسيط يبين كيف يستدعي نموذج لغوي أداة على خادم (الفصل 18، الذكاء الاصطناعي وأمن المعلومات)

في [صفحة عن الأداة](https://siteq8.github.io/CloudMCP-Arsenal/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
