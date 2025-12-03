# WAF Monitoring and Analytics Guide

Comprehensive monitoring setup for `abhimag-website-protection` WAF Web ACL.

## CloudWatch Metrics Overview

### Key WAF Metrics

**Request Metrics:**
- `AllowedRequests` - Requests that passed all rules
- `BlockedRequests` - Requests blocked by any rule  
- `CountedRequests` - Requests that matched count-only rules
- `PassedRequests` - Requests that didn't match any rules

**Rule-Specific Metrics:**
- `RateLimitRule` - Custom rate limiting rule hits
- `CommonRuleSetMetric` - Core rule set blocks
- `KnownBadInputsMetric` - Known bad inputs blocks
- `SQLiRuleSetMetric` - SQL injection rule blocks

## Setting Up CloudWatch Dashboard

### Create Custom Dashboard

1. **CloudWatch Console** → **Dashboards** → **Create dashboard**
2. **Name:** `abhimag-waf-security-dashboard`

### Add Key Widgets

**Widget 1: Request Overview**
```json
{
  "type": "metric",
  "properties": {
    "metrics": [
      ["AWS/WAFV2", "AllowedRequests", "WebACL", "abhimag-website-protection", "Region", "CloudFront", "Rule", "ALL"],
      [".", "BlockedRequests", ".", ".", ".", ".", ".", "."]
    ],
    "period": 300,
    "stat": "Sum",
    "region": "us-east-1",
    "title": "WAF Request Overview"
  }
}
```

**Widget 2: Top Blocking Rules**
```json
{
  "type": "metric",
  "properties": {
    "metrics": [
      ["AWS/WAFV2", "BlockedRequests", "WebACL", "abhimag-website-protection", "Region", "CloudFront", "Rule", "RateLimitRule"],
      ["...", "AWSManagedRulesCommonRuleSet"],
      ["...", "AWSManagedRulesKnownBadInputsRuleSet"],
      ["...", "AWSManagedRulesSQLiRuleSet"]
    ],
    "period": 300,
    "stat": "Sum",
    "region": "us-east-1",
    "title": "Blocks by Rule"
  }
}
```

**Widget 3: Block Rate Percentage**
```json
{
  "type": "metric",
  "properties": {
    "metrics": [
      ["AWS/WAFV2", "BlockedRequests", "WebACL", "abhimag-website-protection", "Region", "CloudFront", "Rule", "ALL", {"stat": "Sum"}],
      [".", "AllowedRequests", ".", ".", ".", ".", ".", ".", {"stat": "Sum"}]
    ],
    "view": "singleValue",
    "region": "us-east-1",
    "title": "Block Rate %",
    "period": 300
  }
}
```

## CloudWatch Alarms Configuration

### High Block Rate Alarm
```bash
aws cloudwatch put-metric-alarm \
    --alarm-name "WAF-abhimag-HighBlockRate" \
    --alarm-description "Unusually high block rate detected" \
    --metric-name "BlockedRequests" \
    --namespace "AWS/WAFV2" \
    --statistic "Sum" \
    --period 300 \
    --evaluation-periods 2 \
    --threshold 100 \
    --comparison-operator "GreaterThanThreshold" \
    --dimensions Name=WebACL,Value=abhimag-website-protection Name=Region,Value=CloudFront Name=Rule,Value=ALL
```

### Rate Limiting Triggered Alarm
```bash
aws cloudwatch put-metric-alarm \
    --alarm-name "WAF-abhimag-RateLimitActive" \
    --alarm-description "Rate limiting rule actively blocking requests" \
    --metric-name "BlockedRequests" \
    --namespace "AWS/WAFV2" \
    --statistic "Sum" \
    --period 300 \
    --evaluation-periods 1 \
    --threshold 10 \
    --comparison-operator "GreaterThanThreshold" \
    --dimensions Name=WebACL,Value=abhimag-website-protection Name=Region,Value=CloudFront Name=Rule,Value=RateLimitRule
```

### SQL Injection Attempts Alarm
```bash
aws cloudwatch put-metric-alarm \
    --alarm-name "WAF-abhimag-SQLiAttacks" \
    --alarm-description "SQL injection attacks detected" \
    --metric-name "BlockedRequests" \
    --namespace "AWS/WAFV2" \
    --statistic "Sum" \
    --period 900 \
    --evaluation-periods 1 \
    --threshold 5 \
    --comparison-operator "GreaterThanThreshold" \
    --dimensions Name=WebACL,Value=abhimag-website-protection Name=Region,Value=CloudFront Name=Rule,Value=AWSManagedRulesSQLiRuleSet
```

## WAF Logging Setup

### Enable WAF Logging
1. **WAF Console** → **Web ACLs** → `abhimag-website-protection`
2. **Logging and metrics** → **Enable logging**
3. **Destination:** CloudWatch Logs
4. **Log group:** `/aws/wafv2/abhimag-website-protection`

### Log Analysis Queries

**Top Blocked IPs:**
```sql
fields @timestamp, httpRequest.clientIp, terminatingRuleId
| filter action = "BLOCK"
| stats count() as blocked_count by httpRequest.clientIp
| sort blocked_count desc
| limit 20
```

**Attack Patterns by Country:**
```sql
fields @timestamp, httpRequest.country, terminatingRuleId, httpRequest.uri
| filter action = "BLOCK"
| stats count() as attacks by httpRequest.country, terminatingRuleId
| sort attacks desc
```

**Rate Limiting Analysis:**
```sql
fields @timestamp, httpRequest.clientIp, httpRequest.uri
| filter terminatingRuleId = "RateLimitRule"
| stats count() as rate_limited_requests by httpRequest.clientIp
| sort rate_limited_requests desc
```

**SQL Injection Attempts:**
```sql
fields @timestamp, httpRequest.clientIp, httpRequest.uri, httpRequest.args
| filter terminatingRuleId like /SQLi/
| sort @timestamp desc
```

**Hourly Block Summary:**
```sql
fields @timestamp, action
| filter action = "BLOCK"
| stats count() as blocked_requests by bin(5m)
| sort @timestamp desc
```

## Security Incident Response

### Automated Response with Lambda

**Lambda Function for High Block Rate:**
```python
import json
import boto3

def lambda_handler(event, context):
    # Parse CloudWatch alarm
    message = json.loads(event['Records'][0]['Sns']['Message'])
    alarm_name = message['AlarmName']
    
    if 'HighBlockRate' in alarm_name:
        # Get recent WAF logs
        logs_client = boto3.client('logs')
        
        query = """
        fields @timestamp, httpRequest.clientIp, terminatingRuleId
        | filter action = "BLOCK"
        | stats count() as blocks by httpRequest.clientIp
        | sort blocks desc
        | limit 10
        """
        
        response = logs_client.start_query(
            logGroupName='/aws/wafv2/abhimag-website-protection',
            startTime=int((datetime.now() - timedelta(minutes=15)).timestamp()),
            endTime=int(datetime.now().timestamp()),
            queryString=query
        )
        
        # Send notification with top attacking IPs
        # Implementation depends on notification method (SNS, Slack, etc.)
        
    return {'statusCode': 200}
```

### Manual Investigation Steps

**When High Block Rate Alarm Triggers:**

1. **Check WAF Sampled Requests:**
   - WAF Console → Web ACL → Sampled requests
   - Look for patterns in blocked requests

2. **Analyze Recent Logs:**
   ```sql
   fields @timestamp, httpRequest.clientIp, httpRequest.uri, terminatingRuleId
   | filter @timestamp > @timestamp - 15m and action = "BLOCK"
   | sort @timestamp desc
   ```

3. **Geographic Analysis:**
   ```sql
   fields httpRequest.country, terminatingRuleId
   | filter @timestamp > @timestamp - 1h and action = "BLOCK"
   | stats count() by httpRequest.country, terminatingRuleId
   ```

4. **Determine Response:**
   - **Legitimate traffic blocked:** Add rule exception
   - **Attack in progress:** Consider temporary IP blocking
   - **DDoS attempt:** Verify rate limiting effectiveness

## Performance Impact Monitoring

### Response Time Analysis
```bash
# Monitor response time with WAF enabled
for i in {1..10}; do
  curl -s -o /dev/null -w "Response time: %{time_total}s\n" https://de6i3ona95a6g.cloudfront.net/
done
```

### WAF Processing Overhead
- **Typical overhead:** 1-5ms per request
- **Complex rules:** Up to 10-20ms
- **Rate limiting:** Minimal overhead (<1ms)

### Cost Monitoring
```bash
# Get WAF costs for current month
aws ce get-cost-and-usage \
    --time-period Start=2024-12-01,End=2024-12-31 \
    --granularity MONTHLY \
    --metrics BlendedCost \
    --group-by Type=DIMENSION,Key=SERVICE \
    --filter file://waf-cost-filter.json
```

## Regular Maintenance Tasks

### Weekly Tasks:
1. **Review blocked requests** for false positives
2. **Check alarm status** and investigate any triggers
3. **Analyze top attacking IPs** and countries
4. **Monitor rule effectiveness** and hit rates

### Monthly Tasks:
1. **Cost analysis** and optimization opportunities
2. **Rule performance review** - remove unused rules
3. **Update rate limiting** thresholds based on traffic patterns
4. **Security posture assessment** - new threats and rules

### Quarterly Tasks:
1. **Full security audit** of WAF configuration
2. **Penetration testing** to validate protection
3. **Disaster recovery testing** for WAF failures
4. **Documentation updates** and team training

## Integration with Security Tools

### AWS Security Hub
```json
{
  "Findings": [
    {
      "SchemaVersion": "2018-10-08",
      "Id": "waf-high-block-rate",
      "ProductArn": "arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default",
      "GeneratorId": "waf-monitoring",
      "AwsAccountId": "123456789012",
      "Types": ["Sensitive Data Identifications/PII"],
      "Title": "WAF High Block Rate Detected",
      "Description": "Unusually high number of blocked requests detected"
    }
  ]
}
```

### Third-Party SIEM Integration
- **Splunk:** Forward CloudWatch logs via Kinesis
- **Elasticsearch:** Use CloudWatch Logs subscription filters
- **Datadog:** Native AWS integration for WAF metrics

## Troubleshooting Common Issues

### False Positives
**Symptoms:** Legitimate requests being blocked
**Investigation:**
```sql
fields @timestamp, httpRequest.uri, httpRequest.args, terminatingRuleId
| filter action = "BLOCK" and httpRequest.clientIp = "YOUR_IP"
| sort @timestamp desc
```

**Resolution:** Add rule exceptions or adjust thresholds

### Performance Issues
**Symptoms:** Slow response times
**Investigation:** Check rule complexity and evaluation order
**Resolution:** Optimize rule order, simplify complex rules

### Missing Blocks
**Symptoms:** Expected attacks not being blocked
**Investigation:** Verify rule configuration and priority
**Resolution:** Test rules in count mode, adjust patterns

---

**Monitoring Status:** Active for https://de6i3ona95a6g.cloudfront.net/  
**Log Retention:** 30 days  
**Alert Channels:** CloudWatch Alarms  
**Review Schedule:** Weekly security reviews
