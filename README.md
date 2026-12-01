# Peephole: Phishing URL Detection

A Python phishing-URL analysis service that combines URL-text machine learning with explainable heuristic signals. **It never opens, crawls, resolves, or fetches the submitted URL.** The peephole analyses the supplied string only.

> **Research/portfolio project, not a production security verdict.** A low-risk result is not proof that a URL is safe. Model scores depend on the training data, and the configured brand list and rules require maintenance.

## What's included

- URL parsing and strict validation for HTTP/HTTPS URLs, hostnames, ports, IDNs and IPv4/IPv6 literals.
- Registrable-domain extraction using the packaged Public Suffix List (`publicsuffix2`), rather than a hand-maintained suffix list.
- Static features: URL structure, host entropy, suspicious wording, IP literals, brand impersonation, lookalike labels and punycode/Unicode indicators.
- Scikit-learn classifier plus independently reported heuristic risk.
- Explainable results with the model probability, rule risk score and combined score shown separately.
- Flask API with request-size limits, rate limiting and optional bearer-token authentication.
- Minimal browser dashboard, Dockerfile, Gunicorn configuration and GitHub Actions tests.

## Project layout

```text
peephole/       feature extraction, model training, prediction and API
data/           synthetic smoke-test dataset (not real-world evidence)
models/         generated model and metrics (created during training)
tests/          feature and API tests
web/            simple analysis dashboard
tools/          synthetic data generator
.github/        CI workflow
Dockerfile      container build
```

## Local setup

Python 3.10+ is recommended.

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Train and test

```bash
python tools/make_synthetic_sample.py
python -m peephole.train --data data/sample_synthetic.csv
pytest -q
```

The included 1,000-row dataset is **synthetic** and only verifies that the training and serving pipeline runs. Its metrics must not be presented as real-world phishing-detection performance. The training command marks synthetic data in `metrics.json`.

For real evaluation, prepare a CSV with:

- `url`: full URL
- `label`: `phishing` or `legitimate`
- `first_seen`: timestamp/date (strongly recommended)
- `source`: provenance/source name (recommended)

Use datasets/feeds such as PhishTank, OpenPhish or URLhaus for malicious examples and a legitimate-domain source such as Tranco for benign examples. Review each provider's terms, attribution requirements, freshness and redistribution permissions. Deduplicate URLs and, where possible, avoid campaign leakage between train and test sets. A chronological holdout is preferred; if it cannot preserve both classes, the trainer reports that it falls back to a stratified random split.

```bash
python -m peephole.train --data data/curated_urls.csv --out models --threshold 0.5
```

Training refuses datasets with fewer than 25 unique URLs per class, or with the same URL labelled both ways. It warns when the classes are heavily imbalanced.

Metrics include precision, recall, F1, balanced accuracy, false-positive rate, false-negative rate, ROC-AUC, average precision/PR-AUC, Brier score and confusion matrix. Evaluate false positives on a separate, current set of popular legitimate sites before choosing a threshold.

## Run locally

```bash
python -m peephole.api
```

Open `http://127.0.0.1:8000`. API example:

```bash
curl -X POST http://127.0.0.1:8000/check \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://paypai.com/login"}'
```

The response reports:

- `ml_probability`: probability estimated by the classifier; not necessarily calibrated.
- `rule_risk_score`: strongest configured heuristic signal.
- `score`: maximum of those two values. It is a combined risk score, **not a calibrated probability**.
- `verdict`: threshold-based category.
- `reasons`: human-readable static indicators.
- `fetched: false`: confirms that the service did not visit the URL.

## API protection

The API applies a default in-memory rate limit of 60 requests/minute per client. For a multi-worker or multi-instance deployment, configure a shared Redis backend:

```bash
export RATELIMIT_STORAGE_URI='redis://localhost:6379/0'
```

Behind a reverse proxy, set `TRUST_PROXY_HEADERS=1` so the limit applies to the real client address rather than the proxy's. Only do this when the proxy overwrites `X-Forwarded-For`. Otherwise clients can spoof their address and get around the limit.

Set a bearer token for private deployments:

```bash
export PHISHING_API_TOKEN='replace-with-a-long-random-secret'
```

Then send `Authorization: Bearer <token>` with `/check` requests. Do not commit secrets. For public deployment, use HTTPS at a reverse proxy/load balancer, a shared rate-limit store, managed secret storage, logging/monitoring, and an explicit abuse policy. The built-in development server is not for production.

## Docker

Train a model first so `models/peephole.joblib` exists, then:

```bash
docker build -t peephole .
docker run --rm -p 8000:8000 -e PHISHING_API_TOKEN='your-secret' peephole
```

The container runs one worker with eight threads, so the in-memory rate limit covers every request in that container. For several containers, set `RATELIMIT_STORAGE_URI` to a shared Redis instance.

For a real deployment, mount/provide the model artifact securely and use a managed Redis service for rate limiting. Run as a non-root user and pin dependency versions in a production lockfile before release.

## Curated data workflow

The synthetic data is only a smoke test. Prepare a licensed, de-duplicated CSV with `url`, `label`, and preferably `first_seen` and `source` columns:

```bash
python tools/prepare_real_dataset.py --input data/curated_urls.csv --output data/curated_urls.normalized.csv
python -m peephole.train --data data/curated_urls.normalized.csv --out models
pytest -q
```

Use an independent chronological or campaign-aware holdout, preserve source and collection provenance, and test false-positive rates on a current set of popular legitimate domains.

## AWS deployment

The CloudFormation bootstrap at `infra/cloudformation.yml` creates an immutable, image-scanned ECR repository, an App Runner ECR access role, a narrowly scoped App Runner runtime role for reading the API token, a single-instance autoscaling configuration, and a GitHub Actions OIDC role restricted to this repository's `main` branch. App Runner provides an AWS-managed HTTPS endpoint and sends service/application logs and metrics to CloudWatch. No custom domain or long-lived AWS access key is required.

Create a bearer token in AWS Secrets Manager, then bootstrap the AWS resources:

```bash
SECRET_ARN="$(aws secretsmanager describe-secret --secret-id peephole/api-token --query ARN --output text)"
aws cloudformation deploy \
  --stack-name peephole-bootstrap \
  --template-file infra/cloudformation.yml \
  --parameter-overrides GitHubRepository=Suleimantj1/peephole ApiTokenSecretArn="$SECRET_ARN" \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

Configure these GitHub Actions repository secrets from the CloudFormation outputs:

- `AWS_DEPLOY_ROLE_ARN` from `GitHubDeployRoleArn`
- `APPRUNNER_ECR_ROLE_ARN` from `AppRunnerECRAccessRoleArn`
- `APPRUNNER_INSTANCE_ROLE_ARN` from `AppRunnerInstanceRoleArn`
- `APPRUNNER_AUTO_SCALING_ARN` from `AppRunnerAutoScalingArn`
- `API_TOKEN_SECRET_ARN` from `ApiTokenSecretArn`

Set the repository Actions variable `AWS_DEPLOY_ENABLED` to `true` after the secrets are configured. Push to `main` to build and scan an immutable container image, then create or update the App Runner service. The workflow waits for a healthy deployment and prints its HTTPS URL. The deployment uses one App Runner instance because the default in-memory rate limiter is process-local; use shared Redis before increasing the instance count.

Do not put AWS credentials or API tokens in the image or repository. For production, rotate the Secrets Manager token, review CloudWatch retention/alarms and App Runner costs, and test the deployed endpoint.

## Security and detection limitations

- **No network enrichment:** no DNS, WHOIS/RDAP, certificate-transparency, TLS or reputation-feed lookups are performed. These can be added as isolated, optional enrichment services with timeouts, caching and strict egress controls.
- **No URL fetching:** do not add automatic crawling to the API. If page-content analysis is ever required, use a separate hardened sandbox with SSRF protections, egress restrictions and disposable workers.
- **Heuristics can be wrong:** HTTPS, TLD choice, suspicious words and brand strings are weak signals in isolation. Maintain the brand-domain allowlist carefully and measure false positives.
- **IDN detection is not complete homograph detection:** punycode/non-ASCII flags identify review-worthy domains; they do not prove malicious intent. The lookalike-letter table covers only a small subset of confusable characters, so visual spoofing can still get past it.
- **Model quality is data-dependent:** refresh feeds, document collection times, deduplicate campaigns and test on later time periods and unseen domains.
- **Calibration:** the model's `predict_proba` output is not guaranteed to be calibrated. The combined score is explicitly not called a probability. Calibrate on a representative validation set before using scores operationally.
- **Operational controls:** review logs and retention, add monitoring and alerting, scan dependencies, and write a deployment-specific threat model before production use. The logging behaviour is described below.

## Scoring, logging and production checklist

**Scoring**

- `RULE_WEIGHTS` in `peephole/predict.py` are hand-set priors, not fitted to data. Check them by removing one rule at a time on a labelled set and measuring the change. Until then, treat them as a guess.
- The brand-domain mappings were written by hand and have not been verified against each company's published domains. Check every entry before relying on it.
- Punycode or non-ASCII names are a review signal only (rule score 0.40). Many legitimate sites use internationalized names. The stronger homoglyph check (0.90) fires only when lookalike letters imitate a brand.
- IDNA conversion uses the `idna` package (IDNA 2008 with UTS #46 mapping), the same rules browsers use.
- The lookalike-letter table is a small subset of Unicode UTS #39. Extend it from the full table.

**Logging**

Each request writes one JSON line with the verdict, score, number of reasons and timing. Logs never contain submitted URLs or hostnames. Set `LOG_LEVEL` to change verbosity. Logs still show traffic patterns, so set a retention period and restrict access.

**Production checklist**

- TLS at a reverse proxy or load balancer. Set `TRUST_PROXY_HEADERS=1` only when the proxy overwrites `X-Forwarded-For`.
- Shared rate-limit storage (Redis) once you run more than one container.
- A bearer token from a secrets manager, rotated on a schedule.
- A log retention period, and a decision on whether to store submitted URLs at all (the current code doesn't).
- Monitoring and alerts on error rates and failed authentication.
- An abuse policy for who may call the API and how often.
- Pinned dependencies (a lockfile) and dependency scanning.
- Retraining on fresh data, with false-positive rates checked on current popular sites before each release.

## Roadmap

1. Curate real, licensed phishing and benign datasets; publish reproducible time-based evaluation.
2. Add optional DNS/RDAP/TLS/reputation enrichment without fetching page content.
3. Calibrate scores and tune thresholds against an operational false-positive budget.
4. Add browser-extension integration and analyst export/reporting.
5. Add infrastructure as code for AWS deployment, monitoring dashboards and security testing.
