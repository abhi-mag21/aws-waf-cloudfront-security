# AWS WAF CloudFront Security Implementation

Complete guide for securing CloudFront distributions with AWS WAF, including predefined AWS managed rules and custom rate limiting.

**Protected Website:** https://de6i3ona95a6g.cloudfront.net/  
**S3 Bucket:** abhimag-staticweb-1  
**WAF Web ACL:** abhimag-website-protection  
**CloudFront Distribution:** de6i3ona95a6g.cloudfront.net

## What is AWS WAF?

AWS Web Application Firewall (WAF) protects web applications from common web exploits and attacks that could affect application availability, compromise security, or consume excessive resources.

### Key Benefits:
- **Real-time protection** against web attacks
- **Rate limiting** to prevent DDoS attacks
- **Managed rules** for common vulnerabilities
- **Custom rules** for specific requirements
- **Detailed logging** and monitoring

## Architecture Overview

```
Internet → CloudFront → WAF Rules → S3 Static Website
                ↓
            Block/Allow Decision
```

## WAF Configuration Details

### Web ACL: `abhimag-website-protection`

**Associated Resource:** CloudFront Distribution `de6i3ona95a6g.cloudfront.net`  
**Region:** Global (CloudFront)  
**Default Action:** Allow

## Implemented Security Rules

### 1. AWS Managed Rules - Core Rule Set
- **Priority:** 1
- **Action:** Block
- **Protection:** 
  - Cross-site scripting (XSS)
  - SQL injection attacks
  - Local file inclusion (LFI)
  - Remote file inclusion (RFI)
- **Cost:** ~$1/month + $0.60 per million requests

### 2. AWS Managed Rules - Known Bad Inputs
- **Priority:** 2
- **Action:** Block
- **Protection:**
  - Known malicious inputs
  - Common attack patterns
  - Exploit attempts
- **Cost:** ~$1/month + $0.60 per million requests

### 3. AWS Managed Rules - SQL Database
- **Priority:** 3
- **Action:** Block
- **Protection:**
  - SQL injection attacks
  - Database-specific exploits
  - Authentication bypass attempts
- **Cost:** ~$1/month + $0.60 per million requests

### 4. Custom Rate Limiting Rule
- **Rule Name:** `RateLimitRule`
- **Priority:** 0 (highest priority)
- **Type:** Rate-based rule
- **Rate Limit:** 2000 requests per 5 minutes
- **Action:** Block
- **Scope:** All requests from same IP
- **Cost:** Free (included in Web ACL)

## Step-by-Step Implementation Guide

### Step 1: Create WAF Web ACL

1. **Navigate to AWS WAF Console**
   - Go to AWS Console → WAF & Shield
   - Select region: **Global (CloudFront)**

2. **Create Web ACL**
   ```
   Name: abhimag-website-protection
   Description: WAF protection for abhimag static website
   CloudFront scope: Global
   Resource association: Configure later
   ```

3. **Default Action**
   - Select: **Allow** (allow requests that don't match any rules)

### Step 2: Add AWS Managed Rules

**Rule 1: Core Rule Set**
```
Rule group: AWS-AWSManagedRulesCommonRuleSet
Priority: 1
Override action: None (use rule group action)
Action: Block
```

**Rule 2: Known Bad Inputs**
```
Rule group: AWS-AWSManagedRulesKnownBadInputsRuleSet
Priority: 2
Override action: None (use rule group action)
Action: Block
```

**Rule 3: SQL Database**
```
Rule group: AWS-AWSManagedRulesSQLiRuleSet
Priority: 3
Override action: None (use rule group action)
Action: Block
```

### Step 3: Create Custom Rate Limiting Rule

1. **Add Your Own Rule**
   ```
   Rule type: Rate-based rule
   Name: RateLimitRule
   Priority: 0
   ```

2. **Rate Limiting Configuration**
   ```
   Rate limit: 2000
   Evaluation window: 5 minutes
   Scope: Consider all requests
   Aggregation: Source IP address
   ```

3. **Action Configuration**
   ```
   Action: Block
   Custom response: Default (403 Forbidden)
   ```

### Step 4: Associate with CloudFront

1. **Add AWS Resources**
   - Resource type: CloudFront distributions
   - Select: de6i3ona95a6g.cloudfront.net
   - Associate

2. **Deployment Time**
   - WAF rules take 5-10 minutes to become active
   - CloudFront propagation: Additional 10-15 minutes

## Testing WAF Protection

### Test Normal Access
```bash
# Should return 200 OK
curl -I https://de6i3ona95a6g.cloudfront.net/
```

### Test Rate Limiting
```bash
# Generate multiple requests to trigger rate limiting
for i in {1..100}; do 
  echo "Request $i"
  curl -s -o /dev/null -w "%{http_code}\n" https://de6i3ona95a6g.cloudfront.net/
  sleep 0.1
done
```

**Expected Results:**
- First ~50 requests: `200` (allowed)
- After rate limit: `403` (blocked by WAF)

### Test Malicious Requests
```bash
# Test SQL injection protection (should be blocked)
curl "https://de6i3ona95a6g.cloudfront.net/?id=1' OR '1'='1"

# Test XSS protection (should be blocked)
curl "https://de6i3ona95a6g.cloudfront.net/?search=<script>alert('xss')</script>"

# Test path traversal (should be blocked)
curl "https://de6i3ona95a6g.cloudfront.net/../../../etc/passwd"
```

## Monitoring and Logging

### CloudWatch Metrics

**Key Metrics to Monitor:**
- **AllowedRequests:** Requests that passed WAF rules
- **BlockedRequests:** Requests blocked by WAF rules
- **CountedRequests:** Requests that matched count-only rules
- **PassedRequests:** Requests that didn't match any rules

### WAF Logs Analysis

**Enable WAF Logging:**
1. WAF Console → Web ACLs → abhimag-website-protection
2. Logging and metrics → Enable logging
3. Destination: CloudWatch Logs or S3 bucket

**Sample Log Entry:**
```json
{
  "timestamp": 1701234567890,
  "formatVersion": 1,
  "webaclId": "arn:aws:wafv2:global:123456789012:global/webacl/abhimag-website-protection",
  "terminatingRuleId": "RateLimitRule",
  "terminatingRuleType": "RATE_BASED",
  "action": "BLOCK",
  "httpRequest": {
    "clientIp": "192.0.2.1",
    "country": "US",
    "uri": "/",
    "method": "GET"
  }
}
```

## Cost Analysis

### Monthly WAF Costs (Estimated)

**Base Costs:**
- Web ACL: $5.00/month
- Rule evaluations: $0.60 per million requests

**Managed Rule Groups:**
- Core Rule Set: $1.00/month
- Known Bad Inputs: $1.00/month  
- SQL Database: $1.00/month

**Total Estimated Cost:** ~$8.60/month + $0.60 per million requests

### Cost Optimization Tips:
- Monitor rule usage and remove unused rules
- Use count mode for testing before blocking
- Set appropriate rate limits to avoid false positives
- Regular review of blocked requests

## Security Best Practices

### Rule Priority Management:
1. **Rate limiting (Priority 0)** - First line of defense
2. **Managed rules (Priority 1-3)** - Specific attack patterns
3. **Custom rules (Priority 4+)** - Business-specific logic

### Regular Maintenance:
- **Weekly:** Review blocked requests for false positives
- **Monthly:** Analyze attack patterns and trends
- **Quarterly:** Update rule configurations based on threats

### Incident Response:
1. **High block rate:** Investigate for potential attacks
2. **False positives:** Adjust rules or add exceptions
3. **New attack patterns:** Create custom rules

## Advanced Configuration

### Geographic Restrictions
```json
{
  "Name": "BlockSpecificCountries",
  "Priority": 4,
  "Statement": {
    "GeoMatchStatement": {
      "CountryCodes": ["CN", "RU", "KP"]
    }
  },
  "Action": {
    "Block": {}
  }
}
```

### IP Whitelist for Admin Access
```json
{
  "Name": "AllowAdminIPs",
  "Priority": 5,
  "Statement": {
    "IPSetReferenceStatement": {
      "ARN": "arn:aws:wafv2:global:123456789012:global/ipset/admin-ips"
    }
  },
  "Action": {
    "Allow": {}
  }
}
```

## Troubleshooting Common Issues

### High False Positive Rate
**Problem:** Legitimate requests being blocked
**Solution:** 
- Change rule action from Block to Count
- Analyze logs for patterns
- Add rule exceptions for legitimate traffic

### Rate Limiting Too Aggressive
**Problem:** Normal users getting blocked
**Solution:**
- Increase rate limit threshold
- Adjust evaluation window
- Consider user session-based limiting

### Rules Not Taking Effect
**Problem:** WAF rules not blocking expected requests
**Solution:**
- Check rule priority order
- Verify CloudFront association
- Wait for full propagation (15-20 minutes)

## Integration with Other AWS Services

### CloudTrail Integration
- Log all WAF configuration changes
- Track rule modifications and associations
- Audit access to WAF resources

### CloudWatch Alarms
```bash
# Create alarm for high block rate
aws cloudwatch put-metric-alarm \
    --alarm-name "WAF-HighBlockRate" \
    --alarm-description "High number of blocked requests" \
    --metric-name "BlockedRequests" \
    --namespace "AWS/WAFV2" \
    --statistic "Sum" \
    --period 300 \
    --threshold 100 \
    --comparison-operator "GreaterThanThreshold"
```

### Security Hub Integration
- Centralized security findings
- Compliance monitoring
- Automated remediation workflows

## File Structure

```
aws-waf-cloudfront-security/
├── README.md
├── docs/
│   ├── rule-configuration.md
│   ├── monitoring-guide.md
│   └── troubleshooting.md
├── scripts/
│   ├── create-waf-acl.json
│   ├── test-waf-protection.sh
│   └── monitor-waf-logs.py
├── examples/
│   ├── custom-rules.json
│   ├── cloudwatch-alarms.json
│   └── log-analysis-queries.txt
└── templates/
    ├── waf-cloudformation.yaml
    └── terraform-waf.tf
```

## Next Steps

### Enhanced Security:
1. **Lambda@Edge Security Headers** - Add HSTS, CSP headers
2. **Origin Access Identity (OAI)** - Secure S3 bucket access
3. **Custom Domain with SSL** - Professional domain setup
4. **AWS Shield Advanced** - Enhanced DDoS protection

### Monitoring Improvements:
1. **Real User Monitoring (RUM)** - Track actual user experience
2. **Custom Dashboards** - Visualize security metrics
3. **Automated Alerting** - Proactive threat detection

---

**Project:** AWS WAF CloudFront Security Implementation  
**Author:** abhi-mag21  
**WAF Web ACL:** abhimag-website-protection  
**Protected Resource:** https://de6i3ona95a6g.cloudfront.net/  
**Implementation Date:** December 2024
