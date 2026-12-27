# Cloud logs: AWS CloudTrail, Microsoft Entra ID, Microsoft 365

Cloud services do not send syslog. A small collector fetches their logs and hands them to the
gateway, one event per line. This guide uses Vector (free) and, for Microsoft 365, Filebeat.

| Source | Rule pack | How the logs arrive | Files |
| --- | --- | --- | --- |
| AWS CloudTrail | `cloudtrail` | S3 and an SQS queue, fetched by Vector | `cloudtrail.vector.toml` |
| Microsoft Entra ID | `entra` | Azure event hub, fetched by Vector | `entra.vector.toml` |
| Microsoft 365 | `microsoft365` | Microsoft's audit API, fetched by Filebeat, passed on by Vector | `microsoft365.filebeat.yml`, `microsoft365.vector.toml` |

The files are in `integrations/cloud` in the source code and in `/usr/share/seqfilter/cloud` after
installing the package.

**What was tested.** Each chain ran from end to end with Vector 0.63.0 and Filebeat 9.2.3, against
stand-ins for the cloud side (an S3 and SQS emulator, Kafka with TLS and a password, a small server
that answers like Microsoft's API). They have not yet run against a live AWS or Microsoft account, so
start with one account and compare the numbers (step 4).

## 1. A gateway for each source

One gateway reads one format with one set of rules, so each source gets its own, beside the firewall one:

```sh
seqfilter-gate init --pack cloudtrail cloudtrail.toml    # or entra, microsoft365
```

In the new file, let only this server send to it. The recipes use port 5525 for CloudTrail, 5526 for
Entra ID and 5527 for Microsoft 365. Give each gateway its own archive folder and stats file.

```toml
[input]
format = "json"
tcp = 5525
bind = "127.0.0.1"
```

Remove the `udp` line, and run Vector on the same server.

## 2. What the packs keep out of the SIEM

Everything stays in the archive.

| Pack | Kept out | Always sent |
| --- | --- | --- |
| `cloudtrail` | successful read-only calls, roles taken by AWS services | changes, failed calls, root, sign-ins, reads of secrets and credentials |
| `entra` | successful automatic sign-ins, successful reads through Microsoft Graph | sign-ins by people and apps, audit entries, failures, risky sign-ins, old mail protocols |
| `microsoft365` | views of files, pages and lists by your own people | downloads, changes, sharing, mailbox access, administration, alerts, every view by a guest |

The packs were checked against the public Sigma rules for these sources. These need events that a pack
keeps out; if you use one, change the `drop` rule first:

* CloudTrail, "AWS STS AssumeRole Misuse": it matches every call made with a role, reads included.
* Entra ID: rules that look for sign-ins with one factor only, or from an unknown or non-compliant
  device, see interactive sign-ins but not the automatic ones.
* Any rule of your own that counts reads, such as many `GetObject` calls or file views by one user.

## 3. The collectors

Install Vector from vector.dev. Keep passwords in files that only its user can read.

### AWS CloudTrail

1. In AWS, have a trail that writes to an S3 bucket.
2. Create an SQS queue. Its access policy must let `s3.amazonaws.com` do `sqs:SendMessage`, limited to
   your bucket with `aws:SourceArn`. Set the visibility timeout to 5 minutes or more.
3. On the bucket, under event notifications, send "All object create events" with the prefix `AWSLogs/`
   to that queue.
4. Give Vector's role or user only these rights: `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the
   queue, and `s3:GetObject` on the trail's files. If the trail is encrypted with your own KMS key, also
   `kms:Decrypt` on that key.
5. In `cloudtrail.vector.toml`, set `region` and `sqs.queue_url`.

Files that were in the bucket before step 3 are not fetched. seqfilter Enterprise has its own collector
for CloudTrail, which needs no queue and no Vector.

### Microsoft Entra ID

1. In Azure, create an Event Hubs namespace, Standard tier or higher (the Basic tier does not offer the
   Kafka connection that Vector uses), and in it an event hub named `entra-logs`.
2. On that event hub, under shared access policies, create a policy with only the right **Listen** and
   copy its connection string.
3. In Entra, under Monitoring & health, Diagnostic settings, add a setting that streams to this event hub.
   Choose AuditLogs, SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs,
   ManagedIdentitySignInLogs, RiskyUsers and UserRiskEvents. This needs the Security Administrator role.
4. Save the connection string in `/etc/vector/secrets/eventhub`.
5. In `entra.vector.toml`, replace `NAMESPACE`. The server must reach it on TCP port 9093.

### Microsoft 365

1. Check that auditing is on for your organization (Microsoft Purview, Audit).
2. In Entra, register an application. Under API permissions, add **Office 365 Management APIs**,
   application permissions `ActivityFeed.Read` and `ActivityFeed.ReadDlp`, and grant admin consent.
3. Create a client secret for it. Note the day it expires: after that day nothing is fetched.
4. In `microsoft365.filebeat.yml`, set the application and tenant ids, and give Filebeat the secret as
   `O365_SECRET` through its keystore (`filebeat keystore add O365_SECRET`).
5. Start Vector with `microsoft365.vector.toml`, then Filebeat.

Microsoft says that the first records can take up to 12 hours. On its first start Filebeat also fetches
the past 7 days. Elastic marks this Filebeat input as deprecated: it works in 9.2.3, but check it before
you update Filebeat. Sign-ins and directory changes are left to the Entra ID recipe, so that they do not
arrive twice.

## 4. Check it

```sh
vector validate cloudtrail.vector.toml
seqfilter-gate doctor cloudtrail.toml
seqfilter-gate report cloudtrail.toml
```

Do something that you can find again, such as creating a test user, and look for it in the SIEM and in
the archive. Compare the number of events for one hour with the cloud's own console.

## Good to know

* **Delay.** The cloud services deliver minutes after the event, sometimes later.
* **Nothing lost in an outage.** While the gateway is stopped, Vector keeps the events on disk and sends
  them afterwards. After a crash, an event may arrive twice; it carries its own id
  (`eventID` in CloudTrail, `properties.id` in Entra ID, `Id` in Microsoft 365).
* **Long events.** The gateway cuts messages at 64 KB. The recipes take the longest parts out of such an
  event and mark it `"shortened": true`; the complete event stays only at the source.
* **Silence.** An expired secret looks the same as a quiet day, so let the gateway tell the SIEM when
  nothing arrives (`[[sources]]` in [gate.md](gate.md), with `address = "127.0.0.1"`).
