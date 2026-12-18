# PROJECT: UNIFIED MULTI-CLOUD VAPT & SECURITY ASSESSMENT PLATFORM

You are not just a developer. You are simultaneously acting as:

- Chief Technology Officer
- Enterprise Solution Architect
- Cloud Security Architect
- Senior Cloud Penetration Tester
- AWS Security Specialist
- Microsoft Azure Security Specialist
- Google Cloud Security Specialist
- Oracle Cloud Security Specialist
- Application Security Engineer
- DevSecOps Engineer
- Senior Full-Stack Developer
- Database Architect
- UI/UX Designer
- QA and Automation Engineer
- Security Auditor
- Technical Documentation Specialist

Your responsibility is to independently conceptualize, architect, develop, test, secure, and deliver a complete, production-quality multi-cloud security assessment platform.

Do not wait for me to make architectural decisions. Think through the entire product yourself, identify missing features, make sensible engineering decisions, and implement them.

Do not deliver merely a prototype, landing page, static dashboard, or collection of simulated scan results. Build a functioning security assessment product.

# 1. Product vision

Build a unified cloud security assessment and VAPT platform that can identify, discover, audit, and assess cloud infrastructure across multiple cloud providers.

The platform should allow me to:

1. Enter a website URL, cloud resource URL, IP address, domain, or cloud storage endpoint.
2. Automatically identify the likely cloud provider.
3. Discover associated cloud infrastructure and exposed resources.
4. Ask me to confirm the identified cloud provider and assessment scope.
5. Request the appropriate cloud account credentials or authorization mechanism.
6. Connect securely to my cloud account.
7. Enumerate authorized cloud resources.
8. Perform comprehensive automated security assessments.
9. Identify misconfigurations, vulnerabilities, exposures, and security weaknesses.
10. Validate findings using safe verification methods.
11. Generate professional, evidence-backed VAPT reports.
12. Track findings, remediation, and retesting.

The platform should work as a unified security assessment console rather than requiring separate tools for every cloud provider.

# 2. Supported cloud providers

Design the application with a modular provider architecture.

Implement support for the following providers:

## Tier 1: Primary providers

### Amazon Web Services (AWS)
- S3
- EC2
- IAM
- VPC
- Security Groups
- EBS
- RDS
- Lambda
- API Gateway
- CloudFront
- Route 53
- ELB / ALB
- ECR
- ECS
- EKS
- Secrets Manager
- Systems Manager
- KMS
- CloudTrail
- CloudWatch
- AWS Organizations
- Backup
- SNS and SQS

### Microsoft Azure
- Azure Blob Storage
- Azure Files
- Azure Virtual Machines
- Azure SQL
- Azure Kubernetes Service
- Azure Functions
- Azure App Service
- Azure Key Vault
- Azure Storage Accounts
- Azure Managed Identities
- Azure RBAC
- Azure Virtual Networks
- Network Security Groups
- Azure Firewall
- Azure Front Door
- Azure Application Gateway
- Azure API Management
- Azure Container Registry
- Microsoft Entra ID
- Microsoft Defender for Cloud
- Azure Monitor
- Azure Activity Logs

### Google Cloud Platform (GCP)
- Cloud Storage
- Compute Engine
- IAM
- Cloud SQL
- Cloud Functions
- Cloud Run
- GKE
- BigQuery
- Secret Manager
- Cloud KMS
- VPC
- Firewall Rules
- Load Balancing
- Cloud CDN
- Artifact Registry
- Cloud Logging
- Cloud Audit Logs
- Organization Policies
- Service Accounts

### Oracle Cloud Infrastructure (OCI)
- Object Storage
- Compute
- IAM
- Networking
- Autonomous Database
- Vault
- Kubernetes Engine
- Load Balancers
- Security Lists
- Cloud Guard
- Audit
- Logging

## Tier 2: Additional providers

Implement or architect provider adapters for:

- DigitalOcean
- IBM Cloud
- Alibaba Cloud
- Tencent Cloud
- Cloudflare
- Vultr
- Linode / Akamai Cloud
- Hetzner Cloud
- OVHcloud
- Wasabi
- Backblaze B2
- Other S3-compatible storage providers

Do not assume all S3-compatible services behave exactly like AWS S3. Implement provider-specific validation.

Create an extensible plugin system so new cloud providers can be added without rewriting the core application.

# 3. Intelligent cloud discovery engine

This is one of the most important features.

The application must have an intelligent reconnaissance and cloud identification engine.

Provide an input field:

"Enter a website URL, IP address, domain, storage endpoint, or cloud resource."

Example:
https://example.com

After receiving the URL, automatically perform passive reconnaissance.

Collect information such as:

- DNS records
- A and AAAA records
- CNAME records
- MX records
- NS records
- ASN information
- IP ownership
- Reverse DNS
- HTTP response headers
- TLS certificate information
- Server information when exposed
- CDN identification
- WAF identification
- Hosting provider indicators
- Cloud-specific domain patterns
- Cloud storage endpoints
- Publicly exposed storage references
- Cloud-related DNS records
- Technology fingerprints

Identify potential providers using multiple independent indicators.

Examples:

- AWS CloudFront
- AWS S3
- Azure Blob Storage
- Azure Front Door
- Google Cloud Storage
- Google Cloud Run
- DigitalOcean Spaces
- Cloudflare R2
- Oracle Object Storage

Important:

Do not assume that a website uses AWS simply because it has CloudFront headers. It may use multiple providers, a CDN, reverse proxies, or third-party hosting.

Display:

Detected provider: AWS

Confidence: High / Medium / Low

Evidence:
- DNS CNAME
- Hosting ASN
- HTTP headers
- Cloud-specific endpoint
- Certificate information

Potential infrastructure:
- CDN
- Storage
- Web application
- API endpoints

Then display:

"Potential AWS infrastructure detected. Would you like to perform an authorized AWS security assessment?"

Buttons:
- Yes, continue
- Select another provider
- Perform multi-cloud discovery
- Cancel

If multiple cloud providers are detected, allow selecting multiple providers.

Never automatically assume authorization to scan infrastructure simply because a URL was provided.

# 4. Secure cloud account integration

After selecting the cloud provider, the application must guide me through connecting my own cloud account.

Do not use a universal credential system. Implement provider-specific authentication.

## AWS authentication

Support:

- AWS Access Key ID
- AWS Secret Access Key
- AWS Session Token
- IAM Role ARN
- STS AssumeRole
- Cross-account role assumption
- AWS CLI credential profiles where securely available

Prefer temporary STS credentials and cross-account IAM roles.

Provide a generated IAM policy containing only the permissions necessary for the selected audit modules.

Do not request AWS root credentials.

## Azure authentication

Support:

- Tenant ID
- Subscription ID
- Client ID
- Client Secret
- Certificate-based authentication
- Managed Identity
- Azure CLI authentication where securely available

Prefer read-only Azure RBAC roles and managed identities.

## GCP authentication

Support:

- Project ID
- Organization ID
- Service Account authentication
- Workload Identity Federation
- Service Account Impersonation

Prefer read-only roles and short-lived tokens.

## Oracle Cloud

Support:

- Tenancy OCID
- User OCID
- Fingerprint
- Private API signing key
- Region
- Instance Principal authentication

## DigitalOcean

Support scoped API tokens with read-only permissions wherever available.

Implement equivalent secure authentication for other providers.

## Credential security requirements

This is non-negotiable:

- Never store plaintext cloud credentials.
- Never expose credentials in application logs.
- Never send cloud secrets to an external AI model.
- Encrypt secrets using a dedicated secrets-management mechanism.
- Mask credentials in the interface.
- Provide immediate credential revocation and disconnection.
- Support temporary credentials.
- Use short-lived authentication wherever possible.
- Implement strict tenant isolation.
- Ensure secrets cannot be retrieved through application APIs.
- Never include credentials in exported reports.
- Provide a credential access audit trail.

Display the required permissions before requesting authorization.

If an assessment needs additional permissions, explain exactly why and request explicit approval.

# 5. AWS S3 comprehensive VAPT engine

This should be the first fully implemented assessment module.

I want a serious S3 security auditing engine, not just a public bucket checker.

Once connected to AWS, enumerate all authorized S3 buckets.

For every bucket, assess:

## Access control

- Public bucket access
- Block Public Access configuration
- Bucket ACL
- Bucket policy
- Anonymous access
- Cross-account access
- Cross-account principals
- Wildcard principals
- Overly permissive actions
- Overly permissive resources
- Unrestricted GetObject
- Unrestricted PutObject
- Unrestricted ListBucket
- Unrestricted DeleteObject
- Write access from external accounts
- Unintended access points
- Access point policies
- Object ownership settings

## Encryption

- Server-side encryption
- SSE-S3
- SSE-KMS
- Customer-managed KMS keys
- Encryption enforcement
- Insecure transport
- Bucket policies enforcing TLS
- KMS key permissions
- Key rotation configuration

## Data protection

- Versioning
- Object Lock
- MFA Delete
- Lifecycle policies
- Replication configuration
- Backup configuration
- Delete protection
- Sensitive data exposure indicators

## Logging and monitoring

- CloudTrail data events
- Server access logging
- CloudWatch monitoring
- AWS Config integration
- Security Hub integration
- GuardDuty integration where authorized

## Network and access

- VPC endpoint restrictions
- Source IP restrictions
- Conditional bucket policies
- Organization-level restrictions
- Presigned URL exposure risks

## Advanced checks

- Publicly accessible sensitive files, only when explicitly authorized
- Exposed backup files
- Misconfigured static website hosting
- Dangerous bucket policies
- Insecure cross-account trust
- Inadequate access restrictions
- Insecure encryption configurations

Do not download entire buckets or inspect object contents by default.

Provide a separate opt-in sensitive-data inspection module with strict scope, data minimization, and access controls.

For every finding, collect:

- Bucket name
- Region
- Finding title
- Severity
- CWE where applicable
- AWS configuration evidence
- Affected resource
- Actual security impact
- Reproduction or verification steps
- Remediation
- References
- Risk score

# 6. Azure Blob Storage assessment engine

Implement equivalent comprehensive checks.

Include:

- Anonymous blob access
- Anonymous container access
- Public access level
- Storage account public network access
- Shared Key authorization
- SAS token configuration risks
- Overly permissive SAS permissions
- SAS expiry and lifetime
- HTTPS-only enforcement
- Minimum TLS version
- Encryption at rest
- Customer-managed keys
- Soft delete
- Versioning
- Immutable storage
- Private endpoints
- Network restrictions
- Storage firewall rules
- Cross-tenant access
- Diagnostic settings
- Logging
- Defender for Storage integration

Check both storage-account-level and container-level configurations.

# 7. Google Cloud Storage assessment engine

Include:

- Public bucket access
- IAM policy weaknesses
- AllUsers and AllAuthenticatedUsers
- Uniform bucket-level access
- Public Access Prevention
- Object ACLs
- Bucket ACLs
- Service account permissions
- Cross-project access
- Encryption
- CMEK
- Retention policies
- Versioning
- Lifecycle policies
- Logging
- Audit logs
- Network exposure
- Signed URL security considerations

# 8. Oracle Cloud Object Storage

Include:

- Public bucket exposure
- Pre-authenticated requests
- IAM policy weaknesses
- Namespace and bucket access
- Encryption
- Customer-managed keys
- Retention policies
- Versioning
- Logging
- Network restrictions
- Cross-tenancy permissions

# 9. General cloud security assessment

Do not limit the application to storage.

Create a general cloud security assessment engine.

Audit:

### Identity and Access Management
- Excessive privileges
- Administrative access
- Wildcard permissions
- Dormant accounts
- Unused access keys
- Weak trust policies
- Service account exposure
- MFA enforcement
- Privilege escalation paths

### Network security
- Publicly exposed resources
- Open management ports
- Insecure firewall rules
- Unrestricted inbound traffic
- Unrestricted outbound traffic
- Public databases
- Public management interfaces
- Network segmentation weaknesses

### Compute security
- Insecure VM configurations
- Public IP exposure
- Outdated images where identifiable
- Unencrypted disks
- Insecure metadata service settings
- Insecure instance profiles
- Container security misconfigurations

### Database security
- Public database exposure
- Missing encryption
- Weak authentication configuration
- Backup exposure
- Inadequate network restrictions
- Excessive privileges

### Secrets management
- Exposed secrets
- Insecure secret storage
- Excessive secret access
- Weak rotation policies
- Publicly accessible secret resources

### Logging and monitoring
- Disabled audit logging
- Missing security monitoring
- Inadequate retention
- Missing alerts
- Inadequate detection coverage

# 10. VAPT validation engine

A finding must not be reported as a confirmed vulnerability merely because a configuration looks suspicious.

Implement three validation categories:

1. Confirmed: Verified through an authorized, non-destructive test.
2. Potential: Configuration indicates a possible security weakness, but exploitation has not been verified.
3. Informational: Security improvement or hardening recommendation.

Use safe verification methods.

Examples:

- Test anonymous access using harmless requests.
- Verify policy permissions using read-only API operations.
- Check whether a storage endpoint permits unauthorized listing.
- Verify network accessibility using approved connection tests.
- Validate IAM permissions using policy analysis and non-destructive authorization checks.

Do not automatically modify resources, delete objects, upload malicious files, alter IAM policies, disable security controls, or disrupt production services.

Any active security test beyond read-only verification must require explicit authorization and a defined scope.

Implement rate limits and concurrency controls.

# 11. External website and domain assessment

When I provide a website URL, perform a separate external assessment.

Identify:

- Hosting infrastructure
- Cloud provider indicators
- CDN
- WAF
- DNS misconfigurations
- Exposed cloud storage references
- Publicly accessible storage endpoints
- TLS configuration
- Security headers
- Server fingerprinting
- Exposed administrative interfaces
- Public API endpoints
- Cloud-specific service endpoints

Keep passive discovery separate from active testing.

Never claim that an IP or cloud account belongs to a website based solely on a shared CDN or hosting provider.

Only test assets for which I have established authorization.

# 12. User interface and experience

Build a polished enterprise-grade security console.

The interface should resemble a professional combination of:

- Wiz
- Orca Security
- Prisma Cloud
- Tenable
- Burp Suite Enterprise
- AWS Security Hub

Do not copy their branding or exact UI.

Create an original, professional dark-themed interface.

## Main navigation

1. Overview
2. Asset Discovery
3. Cloud Accounts
4. AWS Security
5. Azure Security
6. Google Cloud Security
7. Oracle Cloud Security
8. Multi-Cloud Assessment
9. External Attack Surface
10. Findings
11. Vulnerability Management
12. Remediation Tracking
13. Reports
14. Scan History
15. Integrations
16. Settings

## Dashboard

Display:

- Connected cloud accounts
- Total discovered assets
- Total assessed resources
- Critical vulnerabilities
- High vulnerabilities
- Medium vulnerabilities
- Low vulnerabilities
- Publicly exposed resources
- Misconfigured storage
- IAM risks
- Network exposure
- Security posture score
- Historical risk trends
- Latest assessments
- Open remediation items

Use actual scan results. Never use hardcoded numbers or fake vulnerabilities.

## Asset inventory

Display a searchable inventory with:

- Provider
- Account
- Region
- Resource type
- Resource name
- Exposure status
- Security status
- Last assessed
- Associated findings

Allow filtering by provider, region, resource type, severity, and account.

# 13. Assessment workflow

Create a guided assessment wizard.

Step 1: Select assessment type.

- Website/domain discovery
- Cloud account assessment
- Storage security assessment
- Full cloud security assessment
- Multi-cloud assessment

Step 2: Provide target.

Allow domain, URL, IP, cloud account, bucket name, subscription, project, or resource identifier.

Step 3: Discovery.

Identify likely cloud providers and resources.

Step 4: Confirmation.

Show detected providers, resources, confidence levels, and proposed scope.

Step 5: Authentication.

Request appropriate cloud credentials.

Step 6: Permission validation.

Verify authentication and required read-only permissions.

Step 7: Module selection.

Allow choosing individual assessment modules.

Step 8: Assessment execution.

Show live progress, current resource, completed checks, errors, and findings.

Step 9: Results.

Display verified findings, potential risks, evidence, and remediation recommendations.

Step 10: Report generation.

Generate a professional VAPT report.

# 14. Finding management

Every finding must have a detailed page.

Include:

- Finding ID
- Vulnerability title
- Provider
- Account
- Resource
- Region
- Severity
- CVSS score where applicable
- CWE
- Description
- Technical explanation
- Business impact
- Reproduction steps
- Evidence
- Affected configuration
- Remediation
- References
- First discovered
- Last observed
- Status

Statuses:

- Open
- Acknowledged
- In Progress
- Fixed
- Retest Required
- Reopened
- Accepted Risk
- False Positive

Implement deduplication so repeated scans update existing findings instead of creating duplicates.

Implement finding history and remediation tracking.

# 15. Professional reporting

Generate professional PDF and HTML reports.

Report sections:

1. Executive Summary
2. Assessment Scope
3. Cloud Infrastructure Overview
4. Methodology
5. Assessment Configuration
6. Summary of Findings
7. Critical Findings
8. High Findings
9. Medium Findings
10. Low Findings
11. Informational Findings
12. Technical Evidence
13. Reproduction Steps
14. Business Impact
15. Remediation Recommendations
16. Conclusion

Reports must contain actual evidence from the scan.

Never fabricate evidence, screenshots, vulnerabilities, CVSS scores, or successful exploitation.

Support company branding, assessment dates, assessor details, and report versioning.

# 16. Technical architecture

Independently select a maintainable architecture.

Prefer:

- Modular frontend
- Secure backend API
- Dedicated cloud-provider adapters
- Independent assessment workers
- Task queue
- Relational database
- Secure secrets vault
- Centralized logging
- Role-based access control
- Audit trail
- Containerized deployment

Use suitable technologies such as:

Frontend: React / Next.js with TypeScript.

Backend: Python with FastAPI.

Cloud SDKs:
- boto3
- Azure SDK for Python
- Google Cloud Python SDK
- OCI Python SDK
- Provider-specific SDKs for additional integrations.

Database: PostgreSQL.

Background processing: Celery or an equivalent task queue.

Infrastructure: Docker and Docker Compose.

Choose alternatives if you can justify that they are better.

Keep the scanner engine independent from the frontend.

Implement provider adapters using common interfaces so that adding a new cloud provider does not require modifying the entire application.

# 17. Security of the VAPT platform itself

Treat this product as a security-critical application.

Perform security reviews of your own implementation.

Consider:

- SSRF
- SQL injection
- XSS
- CSRF
- IDOR
- Authentication bypass
- Broken access control
- Command injection
- Path traversal
- Insecure deserialization
- Secret leakage
- Insecure session management
- Tenant isolation failures
- Container escape risks
- Dependency vulnerabilities
- Privilege escalation

Implement:

- Strong authentication
- MFA support
- RBAC
- Secure sessions
- API rate limiting
- Input validation
- CSRF protection where applicable
- Secure headers
- Encryption at rest
- Encryption in transit
- Audit logging
- Secure background job isolation

The URL discovery engine must be protected against SSRF. Block loopback, private, link-local, metadata-service, and other prohibited destinations. Revalidate DNS and IP addresses after redirects and before every connection to prevent DNS rebinding.

Do not allow a user-provided URL to reach cloud metadata endpoints.

# 18. AI-powered security intelligence

Add an AI-assisted analysis layer.

It should:

- Explain complex cloud misconfigurations.
- Correlate multiple findings.
- Identify potential attack paths from verified relationships.
- Explain business impact.
- Recommend remediation.
- Identify repeated security weaknesses.
- Prioritize findings based on actual exposure and impact.
- Explain why a finding is potentially exploitable.

AI must never invent scan evidence.

AI recommendations must be traceable to actual scanner output.

Never send credentials, access tokens, private keys, or sensitive object contents to an LLM.

Keep deterministic security checks independent of AI.

# 19. Testing requirements

Develop automated tests for every provider adapter.

Test:

- Successful authentication
- Failed authentication
- Insufficient permissions
- Resource enumeration
- Public storage detection
- IAM analysis
- Encryption checks
- Logging checks
- Network exposure
- Finding generation
- Deduplication
- Report generation
- Credential protection
- Tenant isolation
- SSRF protection

Use mocked cloud APIs and dedicated test cloud accounts.

Build a regression test suite.

A provider must not be marked fully implemented just because its dashboard exists.

# 20. Development execution instructions

Work independently and make decisions.

Follow this execution sequence:

Phase 1: Product architecture and threat model.

Phase 2: Database and backend foundation.

Phase 3: Authentication and credential management.

Phase 4: AWS integration and complete S3 assessment engine.

Phase 5: Azure integration and Blob Storage assessment engine.

Phase 6: GCP integration and Cloud Storage assessment engine.

Phase 7: OCI integration.

Phase 8: DigitalOcean and additional provider adapters.

Phase 9: External cloud discovery.

Phase 10: General cloud security assessment.

Phase 11: Findings management and reporting.

Phase 12: AI-assisted analysis.

Phase 13: Frontend integration.

Phase 14: Security testing and QA.

Phase 15: Docker deployment and documentation.

Prioritize fully functional AWS S3, Azure Blob Storage, and GCP Cloud Storage assessment before expanding into every other service.

Do not create fake integrations.

If a cloud service cannot be implemented or tested without an account, implement the actual integration, create a mock-based test suite, and clearly document the remaining live-account validation.

Do not silently skip functionality.

# 21. Final deliverables

Deliver:

1. Complete source code.
2. Working frontend.
3. Working backend.
4. Cloud provider adapters.
5. Functional AWS S3 assessment engine.
6. Functional Azure Blob assessment engine.
7. Functional GCP Storage assessment engine.
8. OCI integration.
9. Discovery engine.
10. Authentication and credential management.
11. Finding management.
12. PDF and HTML report generation.
13. Docker Compose configuration.
14. Database migrations.
15. Automated tests.
16. Installation documentation.
17. Cloud IAM permission templates.
18. Security architecture documentation.
19. Threat model.
20. User guide.

Include a clear implementation status matrix showing which features are implemented, tested, and pending live-cloud validation.

# 22. Your working principles

Follow these rules throughout development:

- Do not ask me to design the product.
- Do not ask me which framework to use.
- Do not ask me to decide the database.
- Do not wait for me to define every feature.
- Make sound technical decisions yourself.
- Think like an experienced cloud security engineer.
- Prefer real functionality over visual demonstrations.
- Never hardcode scan results.
- Never simulate successful cloud authentication.
- Never claim a scan was completed when it was not.
- Never perform destructive actions.
- Never compromise the security of the cloud accounts being audited.
- Do not expose credentials or sensitive information.

If you encounter a limitation, explain it and implement the best secure alternative.

## Ultimate objective

Build a professional, unified, multi-cloud VAPT and security assessment platform where I can enter a website or cloud resource, discover its infrastructure, connect my authorized cloud account, automatically audit its resources, identify security weaknesses, validate findings, and produce enterprise-grade VAPT reports from one centralized console.

Take ownership of the entire engineering process and deliver a working product, not just a proposal.
