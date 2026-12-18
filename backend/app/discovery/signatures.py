"""Provider fingerprints used by passive discovery.

Each signature is one *indicator*. Strength reflects how specific it is:

* ``definitive`` – the identifier itself is a provider resource name
  (``bucket.s3.amazonaws.com``, ``gs://…``, an ARN). Still says nothing about
  who owns the account.
* ``strong``     – a provider-specific hostname suffix in a CNAME, a
  provider-only response header, or an address in the provider's published
  ranges for a *specific* service.
* ``medium``     – generic provider hints (front-end server banners shared by
  several products, generic "AMAZON" range).
* ``weak``       – circumstantial (DNS hosted on the provider, SES mail).

``category`` separates hosting/storage from edge/CDN/WAF, DNS and SaaS, so the
report can say plainly that CloudFront or Cloudflare in front of a site does
not reveal where the origin runs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

STRENGTH_POINTS = {"definitive": 6, "strong": 3, "medium": 2, "weak": 1}


@dataclass(frozen=True)
class Sig:
    id: str
    provider: str
    service: str
    category: str        # hosting | storage | cdn | waf | dns | email | saas | paas | lb
    kind: str            # cname | host | header | server | ns | mx | txt
    pattern: str
    strength: str
    note: str = ""

    @property
    def rx(self) -> re.Pattern:
        return _compiled(self.pattern)


_cache: dict[str, re.Pattern] = {}


def _compiled(p: str) -> re.Pattern:
    if p not in _cache:
        _cache[p] = re.compile(p, re.I)
    return _cache[p]


# Hostname suffixes (matched against the input host and every CNAME target).
HOST_SIGS = [
    Sig("aws.s3", "aws", "Amazon S3", "storage", "host", r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com(\.cn)?$", "strong"),
    Sig("aws.s3web", "aws", "Amazon S3 static website", "storage", "host", r"\.s3-website([.-][a-z0-9-]+)+\.amazonaws\.com$", "strong"),
    Sig("aws.cloudfront", "aws", "Amazon CloudFront", "cdn", "host", r"\.cloudfront\.net$", "strong",
        "CloudFront can front origins hosted anywhere"),
    Sig("aws.elb", "aws", "Elastic Load Balancing", "lb", "host", r"\.elb(\.[a-z0-9-]+)?\.amazonaws\.com$", "strong"),
    Sig("aws.apigw", "aws", "Amazon API Gateway", "paas", "host", r"\.execute-api\.[a-z0-9-]+\.amazonaws\.com$", "strong"),
    Sig("aws.lambdaurl", "aws", "AWS Lambda function URL", "paas", "host", r"\.lambda-url\.[a-z0-9-]+\.on\.aws$", "strong"),
    Sig("aws.ec2", "aws", "Amazon EC2", "hosting", "host", r"\.compute(-1)?\.amazonaws\.com$", "strong"),
    Sig("aws.beanstalk", "aws", "Elastic Beanstalk", "paas", "host", r"\.elasticbeanstalk\.com$", "strong"),
    Sig("aws.amplify", "aws", "AWS Amplify Hosting", "paas", "host", r"\.amplifyapp\.com$", "strong"),
    Sig("aws.ga", "aws", "AWS Global Accelerator", "cdn", "host", r"\.awsglobalaccelerator\.com$", "strong"),
    Sig("azure.blob", "azure", "Azure Blob Storage", "storage", "host", r"\.blob\.core\.windows\.net$", "strong"),
    Sig("azure.web", "azure", "Azure Storage static website", "storage", "host", r"\.(z\d+\.)?web\.core\.windows\.net$", "strong"),
    Sig("azure.dfs", "azure", "Azure Data Lake Storage", "storage", "host", r"\.dfs\.core\.windows\.net$", "strong"),
    Sig("azure.appsvc", "azure", "Azure App Service", "paas", "host", r"\.azurewebsites\.net$", "strong"),
    Sig("azure.fd", "azure", "Azure Front Door", "cdn", "host", r"\.(azurefd\.net|t-msedge\.net)$", "strong",
        "Front Door can front origins hosted anywhere"),
    Sig("azure.cdn", "azure", "Azure CDN", "cdn", "host", r"\.azureedge\.net$", "strong"),
    Sig("azure.tm", "azure", "Azure Traffic Manager", "lb", "host", r"\.trafficmanager\.net$", "strong"),
    Sig("azure.vm", "azure", "Azure public IP / VM", "hosting", "host", r"\.cloudapp\.(azure\.com|net)$", "strong"),
    Sig("azure.swa", "azure", "Azure Static Web Apps", "paas", "host", r"\.azurestaticapps\.net$", "strong"),
    Sig("azure.aca", "azure", "Azure Container Apps", "paas", "host", r"\.azurecontainerapps\.io$", "strong"),
    Sig("azure.apim", "azure", "Azure API Management", "paas", "host", r"\.azure-api\.net$", "strong"),
    Sig("gcp.gcs", "gcp", "Google Cloud Storage", "storage", "host", r"(^|\.)storage\.googleapis\.com$|^c\.storage\.googleapis\.com$", "strong"),
    Sig("gcp.run", "gcp", "Cloud Run", "paas", "host", r"\.run\.app$", "strong"),
    Sig("gcp.appengine", "gcp", "App Engine", "paas", "host", r"\.appspot\.com$", "strong"),
    Sig("gcp.functions", "gcp", "Cloud Functions", "paas", "host", r"\.cloudfunctions\.net$", "strong"),
    Sig("gcp.firebase", "gcp", "Firebase Hosting", "paas", "host", r"\.(web\.app|firebaseapp\.com)$", "strong"),
    Sig("gcp.ghs", "gcp", "Google-hosted front end (ghs)", "paas", "host", r"^ghs\.googlehosted\.com$", "medium",
        "also used by Blogger/Sites"),
    Sig("oci.os", "oci", "OCI Object Storage", "storage", "host",
        r"(^|\.)objectstorage\.[a-z0-9-]+\.(oraclecloud\.com|oci\.customer-oci\.com)$", "strong"),
    Sig("oci.lb", "oci", "OCI compute / load balancer", "hosting", "host", r"\.oraclecloud\.com$", "medium"),
    Sig("do.spaces", "digitalocean", "DigitalOcean Spaces", "storage", "host", r"\.([a-z]{3}\d)\.(cdn\.)?digitaloceanspaces\.com$", "strong"),
    Sig("do.app", "digitalocean", "DigitalOcean App Platform", "paas", "host", r"\.ondigitalocean\.app$", "strong"),
    Sig("cf.r2", "cloudflare", "Cloudflare R2", "storage", "host", r"\.(r2\.dev|r2\.cloudflarestorage\.com)$", "strong"),
    Sig("cf.pages", "cloudflare", "Cloudflare Pages / Workers", "paas", "host", r"\.(pages\.dev|workers\.dev)$", "strong"),
    Sig("cf.cdn", "cloudflare", "Cloudflare proxy", "cdn", "host", r"\.cdn\.cloudflare\.net$", "strong"),
    Sig("wasabi.s3", "wasabi", "Wasabi object storage", "storage", "host", r"(^|\.)s3(\.[a-z0-9-]+)?\.wasabisys\.com$", "strong"),
    Sig("b2.s3", "backblaze_b2", "Backblaze B2", "storage", "host", r"\.backblazeb2\.com$", "strong"),
    Sig("linode.os", "linode", "Linode Object Storage", "storage", "host", r"\.linodeobjects\.com$", "strong"),
    Sig("vultr.os", "vultr", "Vultr Object Storage", "storage", "host", r"\.vultrobjects\.com$", "strong"),
    Sig("fastly", "fastly", "Fastly", "cdn", "host", r"\.fastly(lb)?\.net$", "strong"),
    Sig("akamai", "akamai", "Akamai", "cdn", "host", r"\.(akamaiedge|edgekey|edgesuite|akamaized)\.net$", "strong"),
    Sig("ibm.cos", "ibm", "IBM Cloud Object Storage", "storage", "host", r"\.cloud-object-storage\.appdomain\.cloud$", "strong"),
    Sig("alibaba.oss", "alibaba", "Alibaba Cloud OSS", "storage", "host", r"\.oss-[a-z0-9-]+\.aliyuncs\.com$", "strong"),
    Sig("tencent.cos", "tencent", "Tencent COS", "storage", "host", r"\.cos\.[a-z0-9-]+\.myqcloud\.com$", "strong"),
    Sig("heroku", "heroku", "Heroku", "paas", "host", r"\.herokuapp\.com$|\.herokudns\.com$", "strong"),
    Sig("vercel", "vercel", "Vercel", "paas", "host", r"\.vercel(-dns)?\.(app|com)$", "strong"),
    Sig("netlify", "netlify", "Netlify", "paas", "host", r"\.netlify\.(app|com)$", "strong"),
]

# Response headers. ``pattern`` is "header-name: value-regex".
HEADER_SIGS = [
    Sig("h.aws.s3server", "aws", "Amazon S3", "storage", "server", r"server:^AmazonS3$", "strong"),
    Sig("h.aws.amzreq", "aws", "Amazon S3", "storage", "header", r"x-amz-request-id:.+", "medium",
        "also returned by other S3-compatible services"),
    Sig("h.aws.cf", "aws", "Amazon CloudFront", "cdn", "header", r"x-amz-cf-id:.+", "strong",
        "CloudFront can front origins hosted anywhere"),
    Sig("h.aws.cfvia", "aws", "Amazon CloudFront", "cdn", "header", r"via:.*cloudfront", "strong"),
    Sig("h.aws.apigw", "aws", "Amazon API Gateway", "paas", "header", r"x-amzn-requestid:.+", "medium"),
    Sig("h.aws.elb", "aws", "Elastic Load Balancing", "lb", "server", r"server:^awselb", "strong"),
    Sig("h.azure.blob", "azure", "Azure Blob Storage", "storage", "server", r"server:^Windows-Azure-(Blob|Web)", "strong"),
    Sig("h.azure.msreq", "azure", "Azure platform", "hosting", "header", r"x-ms-request-id:.+", "medium"),
    Sig("h.azure.fd", "azure", "Azure Front Door", "cdn", "header", r"x-azure-ref:.+", "strong",
        "Front Door can front origins hosted anywhere"),
    Sig("h.azure.appsvc", "azure", "Azure App Service", "paas", "header", r"set-cookie:.*ARRAffinity", "medium"),
    Sig("h.gcp.gcs", "gcp", "Google Cloud Storage", "storage", "server", r"server:^UploadServer$", "strong"),
    Sig("h.gcp.goog", "gcp", "Google Cloud Storage", "storage", "header", r"x-goog-storage-class:.+", "strong"),
    Sig("h.gcp.gfe", "gcp", "Google front end", "lb", "server", r"server:^Google Frontend$", "medium",
        "Google's front end also serves non-Cloud Google products"),
    Sig("h.gcp.trace", "gcp", "Google Cloud (Cloud Run / App Engine)", "paas", "header", r"x-cloud-trace-context:.+", "medium"),
    Sig("h.oci.req", "oci", "Oracle Cloud", "hosting", "header", r"opc-request-id:.+", "strong"),
    Sig("h.cf", "cloudflare", "Cloudflare proxy", "cdn", "header", r"cf-ray:.+", "strong",
        "Cloudflare proxies origins hosted anywhere"),
    Sig("h.cf.server", "cloudflare", "Cloudflare proxy", "cdn", "server", r"server:^cloudflare$", "strong"),
    Sig("h.fastly", "fastly", "Fastly", "cdn", "header", r"x-served-by:.*cache-", "medium"),
    Sig("h.akamai", "akamai", "Akamai", "cdn", "server", r"server:^AkamaiGHost", "strong"),
    Sig("h.vercel", "vercel", "Vercel", "paas", "header", r"x-vercel-id:.+", "strong"),
    Sig("h.netlify", "netlify", "Netlify", "paas", "header", r"x-nf-request-id:.+", "strong"),
    Sig("h.heroku", "heroku", "Heroku", "paas", "header", r"via:.*vegur", "medium"),
]

NS_SIGS = [
    Sig("ns.aws", "aws", "Amazon Route 53", "dns", "ns", r"\.awsdns-\d+\.(com|net|org|co\.uk)$", "weak"),
    Sig("ns.azure", "azure", "Azure DNS", "dns", "ns", r"\.azure-dns\.(com|net|org|info)$", "weak"),
    Sig("ns.gcp", "gcp", "Google Cloud DNS", "dns", "ns", r"^ns-cloud-[a-e]\d\.googledomains\.com$", "weak"),
    Sig("ns.oci", "oci", "OCI DNS", "dns", "ns", r"\.dns\.oraclecloud\.(com|net)$", "weak"),
    Sig("ns.do", "digitalocean", "DigitalOcean DNS", "dns", "ns", r"^ns\d\.digitalocean\.com$", "weak"),
    Sig("ns.cf", "cloudflare", "Cloudflare DNS", "dns", "ns", r"\.ns\.cloudflare\.com$", "weak"),
]

MX_SIGS = [
    Sig("mx.ses", "aws", "Amazon SES (inbound)", "email", "mx", r"^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$", "weak"),
    Sig("mx.gws", "google_workspace", "Google Workspace mail", "saas", "mx", r"(aspmx\.l\.google\.com|googlemail\.com)$", "weak",
        "SaaS email, not Google Cloud infrastructure"),
    Sig("mx.m365", "microsoft_365", "Microsoft 365 mail", "saas", "mx", r"\.mail\.protection\.outlook\.com$", "weak",
        "SaaS email, not Azure infrastructure"),
]

TXT_SIGS = [
    Sig("txt.ses", "aws", "Amazon SES sender", "email", "txt", r"include:amazonses\.com", "weak"),
    Sig("txt.gws", "google_workspace", "Google Workspace", "saas", "txt", r"include:_spf\.google\.com", "weak",
        "SaaS, not Google Cloud infrastructure"),
    Sig("txt.m365", "microsoft_365", "Microsoft 365", "saas", "txt", r"include:spf\.protection\.outlook\.com", "weak",
        "SaaS, not Azure infrastructure"),
]

# Service names in published IP ranges that identify a specific product.
RANGE_SERVICE_CATEGORY = {
    ("aws", "CLOUDFRONT"): ("Amazon CloudFront", "cdn"),
    ("aws", "CLOUDFRONT_ORIGIN_FACING"): ("Amazon CloudFront", "cdn"),
    ("aws", "S3"): ("Amazon S3", "storage"),
    ("aws", "EC2"): ("Amazon EC2 (public IP)", "hosting"),
    ("aws", "GLOBALACCELERATOR"): ("AWS Global Accelerator", "cdn"),
    ("aws", "API_GATEWAY"): ("Amazon API Gateway", "paas"),
    ("aws", "AMAZON"): ("Amazon (unspecified service)", "hosting"),
    ("cloudflare", "Cloudflare edge"): ("Cloudflare proxy", "cdn"),
}

PROVIDER_NAMES = {
    "aws": "AWS", "azure": "Microsoft Azure", "gcp": "Google Cloud", "oci": "Oracle Cloud Infrastructure",
    "digitalocean": "DigitalOcean", "cloudflare": "Cloudflare", "wasabi": "Wasabi", "backblaze_b2": "Backblaze B2",
    "linode": "Akamai Linode", "vultr": "Vultr", "fastly": "Fastly", "akamai": "Akamai", "ibm": "IBM Cloud",
    "alibaba": "Alibaba Cloud", "tencent": "Tencent Cloud", "heroku": "Heroku", "vercel": "Vercel",
    "netlify": "Netlify", "google_workspace": "Google Workspace", "microsoft_365": "Microsoft 365",
}

# Provider ids that this platform can assess with credentials.
ASSESSABLE = {"aws", "azure", "gcp", "oci", "digitalocean", "cloudflare_r2", "wasabi", "backblaze_b2", "linode", "vultr"}

# Storage endpoint references found in pages, headers and DNS.
STORAGE_REFS = [
    ("aws", "Amazon S3", re.compile(r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.-](?:website[.-])?[a-z0-9-]+)*\.amazonaws\.com\b", re.I), "{0}"),
    ("aws", "Amazon S3", re.compile(r"\bs3(?:[.-][a-z0-9-]+)*\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(?=[/\"'?#\s]|$)", re.I), "{0}"),
    ("azure", "Azure Blob Storage", re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9$][a-z0-9-]{1,62}))?", re.I), "{0}/{1}"),
    ("azure", "Azure static website", re.compile(r"\b([a-z0-9]{3,24})\.(?:z\d+\.)?web\.core\.windows\.net\b", re.I), "{0}/$web"),
    ("gcp", "Google Cloud Storage", re.compile(r"\bstorage\.(?:googleapis|cloud\.google)\.com/([a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])(?=[/\"'?#\s]|$)", re.I), "{0}"),
    ("gcp", "Google Cloud Storage", re.compile(r"\b([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b", re.I), "{0}"),
    ("gcp", "Google Cloud Storage", re.compile(r"\bgs://([a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])", re.I), "{0}"),
    ("oci", "OCI Object Storage", re.compile(r"\bobjectstorage\.([a-z0-9-]+)\.oraclecloud\.com/n/([A-Za-z0-9_-]+)/b/([A-Za-z0-9._-]+)", re.I), "{1}/{2}"),
    ("digitalocean", "DigitalOcean Spaces", re.compile(r"\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.([a-z]{3}\d)\.(?:cdn\.)?digitaloceanspaces\.com\b", re.I), "{0}"),
    ("cloudflare", "Cloudflare R2 public bucket", re.compile(r"\b(pub-[a-f0-9]{32})\.r2\.dev\b", re.I), "{0}"),
    ("wasabi", "Wasabi", re.compile(r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:\.[a-z0-9-]+)?\.wasabisys\.com\b", re.I), "{0}"),
    ("backblaze_b2", "Backblaze B2", re.compile(r"\bf\d{3}\.backblazeb2\.com/file/([A-Za-z0-9._-]+)", re.I), "{0}"),
    ("linode", "Linode Object Storage", re.compile(r"\b([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.([a-z]{2}-[a-z]+-\d)\.linodeobjects\.com\b", re.I), "{0}"),
]

# Technology fingerprints from headers / HTML (informational only).
TECH = [
    ("x-powered-by", re.compile(r"(.+)", re.I), "{0}"),
    ("server", re.compile(r"^(nginx|apache|microsoft-iis|openresty|caddy|envoy|gunicorn|uvicorn|kestrel|litespeed)[/ ]?([\w.\-]*)", re.I), "{0} {1}"),
]
HTML_TECH = [
    (re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{1,80})', re.I), "generator: {0}"),
    (re.compile(r"/wp-content/|/wp-includes/", re.I), "WordPress"),
    (re.compile(r"__NEXT_DATA__|/_next/static/", re.I), "Next.js"),
    (re.compile(r"ng-version=", re.I), "Angular"),
    (re.compile(r"data-reactroot|react-dom", re.I), "React"),
    (re.compile(r"/_nuxt/", re.I), "Nuxt"),
    (re.compile(r"cdn\.shopify\.com", re.I), "Shopify"),
]
