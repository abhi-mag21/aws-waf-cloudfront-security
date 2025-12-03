# WAF Rule Configuration Guide

Detailed configuration for `abhimag-website-protection` Web ACL rules.

## Rule Priority and Evaluation Order

WAF evaluates rules in priority order (0 = highest priority):

```
Priority 0: RateLimitRule (Custom)
Priority 1: AWS-AWSManagedRulesCommonRuleSet
Priority 2: AWS-AWSManagedRulesKnownBadInputsRuleSet  
Priority 3: AWS-AWSManagedRulesSQLiRuleSet
Default Action: Allow
```

## Custom Rate Limiting Rule

### Configuration Details:
```json
{
  "Name": "RateLimitRule",
  "Priority": 0,
  "Statement": {
    "RateBasedStatement": {
      "Limit": 2000,
      "AggregateKeyType": "IP",
      "EvaluationWindowSec": 300
    }
  },
  "Action": {
    "Block": {}
  },
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "RateLimitRule"
  }
}
```

### How It Works:
- **Tracks requests per IP** over 5-minute windows
- **Blocks IP** when >2000 requests in 5 minutes
- **Automatic unblock** after rate drops below threshold
- **Sampling enabled** for debugging

### Tuning Guidelines:
```
Low Traffic Site: 500-1000 requests/5min
Medium Traffic: 1000-2000 requests/5min  
High Traffic: 2000-5000 requests/5min
API Endpoints: 100-500 requests/5min
```

## AWS Managed Rule Groups

### 1. Core Rule Set (AWSManagedRulesCommonRuleSet)

**Purpose:** Protection against OWASP Top 10 vulnerabilities

**Key Rules:**
- **GenericRFI_QUERYARGUMENTS** - Remote file inclusion
- **GenericRFI_URIPATH** - Path-based RFI attacks
- **SizeRestrictions_QUERYSTRING** - Oversized query strings
- **SizeRestrictions_Cookie** - Large cookie attacks
- **SizeRestrictions_BODY** - Request body size limits
- **CrossSiteScripting_QUERYARGUMENTS** - XSS in parameters
- **CrossSiteScripting_BODY** - XSS in request body

**Configuration:**
```json
{
  "Name": "AWS-AWSManagedRulesCommonRuleSet",
  "Priority": 1,
  "Statement": {
    "ManagedRuleGroupStatement": {
      "VendorName": "AWS",
      "Name": "AWSManagedRulesCommonRuleSet"
    }
  },
  "OverrideAction": {
    "None": {}
  }
}
```

### 2. Known Bad Inputs (AWSManagedRulesKnownBadInputsRuleSet)

**Purpose:** Block requests with known malicious patterns

**Key Rules:**
- **Host_localhost_HEADER** - Localhost header attacks
- **PROPFIND_METHOD** - WebDAV PROPFIND method
- **ExploitablePaths_URIPATH** - Common exploit paths
- **BadAuthToken_COOKIE_AUTHORIZATION** - Malformed auth tokens

**Common Blocked Patterns:**
```
/admin/config.php
/wp-admin/admin-ajax.php
/.env
/phpMyAdmin/
/cgi-bin/
```

### 3. SQL Database (AWSManagedRulesSQLiRuleSet)

**Purpose:** Advanced SQL injection protection

**Key Rules:**
- **SQLi_QUERYARGUMENTS** - SQL injection in parameters
- **SQLi_BODY** - SQL injection in request body
- **SQLi_COOKIE** - SQL injection via cookies
- **SQLi_URIPATH** - SQL injection in URL path

**Blocked SQL Patterns:**
```sql
' OR '1'='1
'; DROP TABLE users; --
UNION SELECT * FROM
INSERT INTO users
UPDATE users SET
```

## Rule Exceptions and Customization

### Adding Rule Exceptions

**Scenario:** Legitimate request blocked by managed rule

**Solution:** Add rule exception
```json
{
  "Name": "AllowLegitimateTraffic",
  "Statement": {
    "AndStatement": {
      "Statements": [
        {
          "ByteMatchStatement": {
            "SearchString": "legitimate-user-agent",
            "FieldToMatch": {
              "SingleHeader": {
                "Name": "user-agent"
              }
            },
            "TextTransformations": [
              {
                "Priority": 0,
                "Type": "LOWERCASE"
              }
            ],
            "PositionalConstraint": "CONTAINS"
          }
        }
      ]
    }
  },
  "Action": {
    "Allow": {}
  }
}
```

### Custom Rules for Static Websites

**Block Non-GET Methods:**
```json
{
  "Name": "BlockNonGETMethods",
  "Priority": 4,
  "Statement": {
    "NotStatement": {
      "Statement": {
        "ByteMatchStatement": {
          "SearchString": "GET",
          "FieldToMatch": {
            "Method": {}
          },
          "TextTransformations": [
            {
              "Priority": 0,
              "Type": "NONE"
            }
          ],
          "PositionalConstraint": "EXACTLY"
        }
      }
    }
  },
  "Action": {
    "Block": {}
  }
}
```

**Block File Upload Attempts:**
```json
{
  "Name": "BlockFileUploads",
  "Priority": 5,
  "Statement": {
    "OrStatement": {
      "Statements": [
        {
          "ByteMatchStatement": {
            "SearchString": "multipart/form-data",
            "FieldToMatch": {
              "SingleHeader": {
                "Name": "content-type"
              }
            },
            "TextTransformations": [
              {
                "Priority": 0,
                "Type": "LOWERCASE"
              }
            ],
            "PositionalConstraint": "CONTAINS"
          }
        }
      ]
    }
  },
  "Action": {
    "Block": {}
  }
}
```

## Geographic Restrictions

### Block Specific Countries:
```json
{
  "Name": "BlockHighRiskCountries",
  "Priority": 6,
  "Statement": {
    "GeoMatchStatement": {
      "CountryCodes": ["CN", "RU", "KP", "IR"]
    }
  },
  "Action": {
    "Block": {}
  }
}
```

### Allow Only Specific Regions:
```json
{
  "Name": "AllowOnlyTrustedRegions",
  "Priority": 7,
  "Statement": {
    "NotStatement": {
      "Statement": {
        "GeoMatchStatement": {
          "CountryCodes": ["US", "CA", "GB", "DE", "FR", "IN"]
        }
      }
    }
  },
  "Action": {
    "Block": {}
  }
}
```

## IP-Based Rules

### Create IP Set:
```bash
aws wafv2 create-ip-set \
    --name "TrustedIPs" \
    --scope CLOUDFRONT \
    --ip-address-version IPV4 \
    --addresses "203.0.113.0/24" "198.51.100.0/24"
```

### Allow Trusted IPs:
```json
{
  "Name": "AllowTrustedIPs",
  "Priority": 8,
  "Statement": {
    "IPSetReferenceStatement": {
      "ARN": "arn:aws:wafv2:global:123456789012:global/ipset/TrustedIPs"
    }
  },
  "Action": {
    "Allow": {}
  }
}
```

## Testing Rule Configuration

### Test Individual Rules:

**Test Rate Limiting:**
```bash
# Generate rapid requests
for i in {1..50}; do
  curl -s -w "%{http_code} " https://de6i3ona95a6g.cloudfront.net/
done
```

**Test SQL Injection Protection:**
```bash
# Should return 403
curl "https://de6i3ona95a6g.cloudfront.net/?id=1' UNION SELECT * FROM users--"
```

**Test XSS Protection:**
```bash
# Should return 403  
curl "https://de6i3ona95a6g.cloudfront.net/?q=<script>alert('xss')</script>"
```

**Test File Inclusion:**
```bash
# Should return 403
curl "https://de6i3ona95a6g.cloudfront.net/?file=../../../etc/passwd"
```

## Rule Performance Optimization

### Count Mode Testing:
Before blocking, test rules in count mode:
```json
{
  "Action": {
    "Count": {}
  }
}
```

### Sampling Configuration:
```json
{
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "CustomRuleName"
  }
}
```

### Rule Evaluation Limits:
- **Maximum rules per Web ACL:** 1,500
- **Maximum rule groups:** 50
- **Maximum nested statements:** 5 levels
- **Maximum IP addresses per IP set:** 10,000

## Monitoring Rule Effectiveness

### Key Metrics:
- **Block rate:** Should be <5% for normal traffic
- **False positive rate:** Monitor legitimate blocks
- **Rule hit distribution:** Which rules trigger most

### CloudWatch Queries:
```sql
-- Top blocked rules
fields @timestamp, terminatingRuleId, httpRequest.clientIp
| filter action = "BLOCK"
| stats count() by terminatingRuleId
| sort count desc

-- Geographic distribution of blocks
fields @timestamp, httpRequest.country, action
| filter action = "BLOCK"  
| stats count() by httpRequest.country
| sort count desc
```

## Best Practices

### Rule Management:
1. **Start with count mode** for new rules
2. **Monitor for 24-48 hours** before enabling block
3. **Regular review** of blocked requests
4. **Document exceptions** and reasoning

### Performance Considerations:
1. **Minimize complex rules** - Use simple statements when possible
2. **Optimize rule order** - Most specific rules first
3. **Use managed rules** - AWS-optimized performance
4. **Regular cleanup** - Remove unused rules

### Security Guidelines:
1. **Defense in depth** - Multiple rule layers
2. **Regular updates** - Keep managed rules current
3. **Incident response** - Plan for rule adjustments
4. **Testing procedures** - Validate rule changes

---

**Configuration Status:** Active and protecting https://de6i3ona95a6g.cloudfront.net/  
**Last Updated:** December 2024  
**Rule Count:** 4 (1 custom + 3 managed rule groups)
