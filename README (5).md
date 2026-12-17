# AWS IAM Least-Privilege Hardening: Access Review, MFA Enforcement, and Role-Based Access

A hands-on identity and access management project in AWS. I took an over-permissioned IAM group, ran an access review, replaced its broad AWS-managed policies with a custom least-privilege policy, required MFA with an explicit-deny policy, and added an MFA-protected role for investigations. I then confirmed every control with the IAM Policy Simulator, real console sign-ins, and CloudTrail logs.

**Skills shown:** least privilege · access reviews · MFA enforcement · IAM roles and STS temporary credentials · policy testing · CloudTrail audit evidence · IAM troubleshooting

---

## Summary of results

| Control | Before | After | How I checked it |
|---|---|---|---|
| Group permissions | 3 broad AWS-managed policies, **196 allowed services**, none ever used | 1 custom read-only monitoring policy (CloudTrail + CloudWatch) | Access Advisor, Policy Simulator |
| MFA | Not required for IAM users | Explicit deny on everything except MFA setup until the user signs in with MFA | Policy Simulator + real sign-ins with and without MFA |
| Investigation access | None | `SOC-Investigator` role (SecurityAudit, read-only), assumable only with MFA | Role switch + CloudTrail `AssumedRole` record |
| Root account | MFA on, no access keys | Unchanged (already compliant) | IAM Dashboard security recommendations |

---

## Environment

- **AWS account:** personal lab account
- **Group:** `SOC_Engineers` (4 IAM users)
- **Test users:** `Black_flash` (MFA enrolled), plus a temporary user `test_no_mfa` (no MFA, deleted after testing)
- **Tools:** IAM console, IAM Access Advisor, IAM Policy Simulator, AWS CloudTrail Event history

---

## Phase 1: Access review and least-privilege policy

### Finding
The `SOC_Engineers` group had three broad AWS-managed policies attached. Access Advisor showed **196 allowed services**, and **none of them had ever been accessed**. The group had far more access than it used.

![Access Advisor before](screenshots/01-access-advisor-before.png)

### Fix
I removed the three managed policies and replaced them with one custom policy that allows only what a SOC analyst needs: reading audit logs and monitoring data.

**`SOC-Engineers-LeastPrivilege-Monitoring`**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAuditLogs",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadMonitoring",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
        "logs:Describe*",
        "logs:Get*",
        "logs:FilterLogEvents",
        "logs:StartQuery",
        "logs:GetQueryResults"
      ],
      "Resource": "*"
    }
  ]
}
```

![Access Advisor after](screenshots/02-access-advisor-after.png)

### Validation (IAM Policy Simulator)
| Action | Result | Why |
|---|---|---|
| `s3:DeleteBucket` | **Denied** (implicit deny) | No policy allows it, so AWS denies it by default |
| `cloudtrail:LookupEvents` | **Allowed** (explicit allow) | Granted by the `ReadAuditLogs` statement |

![Policy Simulator: least privilege](screenshots/03-simulator-least-privilege.png)

---

## Phase 2: Requiring MFA

### Approach
I wrote a policy with an **explicit deny** on every action except the few a user needs to set up their own MFA device. The deny applies only when the request was **not** made with MFA (`aws:MultiFactorAuthPresent = false`). An explicit deny overrides any allow, so a user without MFA can't do anything else, even with other permissions attached.

**`Require-MFA`**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowSelfManageMFA",
      "Effect": "Allow",
      "Action": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:ListMFADevices",
        "iam:ResyncMFADevice",
        "iam:GetUser",
        "iam:ChangePassword"
      ],
      "Resource": [
        "arn:aws:iam::*:user/${aws:username}",
        "arn:aws:iam::*:mfa/*"
      ]
    },
    {
      "Sid": "AllowListMFA",
      "Effect": "Allow",
      "Action": ["iam:ListVirtualMFADevices", "iam:GetAccountPasswordPolicy"],
      "Resource": "*"
    },
    {
      "Sid": "DenyAllWithoutMFA",
      "Effect": "Deny",
      "NotAction": [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:ListMFADevices",
        "iam:ListVirtualMFADevices",
        "iam:ResyncMFADevice",
        "iam:GetUser",
        "iam:ChangePassword",
        "iam:GetAccountPasswordPolicy",
        "sts:GetSessionToken"
      ],
      "Resource": "*",
      "Condition": {
        "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" }
      }
    }
  ]
}
```

### Validation
**Policy Simulator:** I ran the same action with the MFA condition set both ways.

| `aws:MultiFactorAuthPresent` | `cloudtrail:LookupEvents` |
|---|---|
| Not present (no MFA) | **Denied**, explicit deny |
| `true` | **Allowed** |

![Simulator: no MFA](screenshots/04-simulator-no-mfa-denied.png)
![Simulator: with MFA](screenshots/05-simulator-mfa-allowed.png)

**Real sign-ins:** same group, same policies, two users.

| User | MFA at sign-in | Opening CloudTrail Event history |
|---|---|---|
| `Black_flash` | Yes | Allowed. Events load. AWS Config is still denied (least privilege) |
| `test_no_mfa` | No | **Denied:** *"explicit deny in an identity-based policy: Require-MFA"* |

![Sign-in with MFA: allowed](screenshots/06-signin-mfa-allowed.png)
![Sign-in without MFA: explicit deny](screenshots/07-signin-no-mfa-denied.png)

I deleted the temporary `test_no_mfa` user after testing.

---

## Phase 3: MFA-protected role for investigations

### Approach
I created a `SOC-Investigator` role with the AWS-managed **SecurityAudit** policy (read-only security settings). Using the role requires trust on both sides:

1. **Role trust policy:** only principals in this account may assume it, and **only with MFA** (`aws:MultiFactorAuthPresent = true`).
2. **Group permission:** members of `SOC_Engineers` may call `sts:AssumeRole` on this one role ARN only.

**Inline group policy: `Allow-Assume-SOC-Investigator`**
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "sts:AssumeRole",
    "Resource": "arn:aws:iam::<ACCOUNT_ID>:role/SOC-Investigator"
  }]
}
```

![Role trust policy requiring MFA](screenshots/08-role-trust-policy.png)
![Switched into SOC-Investigator](screenshots/09-role-switched.png)

### Validation: CloudTrail audit evidence
While in the role, I looked up the activity in CloudTrail Event history. The `userIdentity` block of a `GetRole` call made in the role session (sensitive values removed):

```json
"userIdentity": {
  "type": "AssumedRole",
  "arn": "arn:aws:sts::<ACCOUNT_ID>:assumed-role/SOC-Investigator/Black_flash",
  "accessKeyId": "ASIA****************",
  "sessionContext": {
    "sessionIssuer": {
      "type": "Role",
      "arn": "arn:aws:iam::<ACCOUNT_ID>:role/SOC-Investigator"
    },
    "attributes": {
      "mfaAuthenticated": "true"
    }
  }
},
"eventSource": "iam.amazonaws.com",
"eventName": "GetRole",
"sessionCredentialFromConsole": "true"
```

| Field | What it shows |
|---|---|
| `type: AssumedRole` | The action was taken through a role, not as the user directly |
| `assumed-role/SOC-Investigator/Black_flash` | Who acted, and through which role |
| `accessKeyId` starts with `ASIA` | Temporary STS credentials (long-term access keys start with `AKIA`) |
| `mfaAuthenticated: true` | The MFA requirement held all the way through the role session |

![CloudTrail AssumedRole record](screenshots/10-cloudtrail-assumedrole.png)

---

## Troubleshooting: implicit deny vs. explicit deny

While testing, one user (`domain_expansion`) was denied CloudTrail access with:

> *"...because **no identity-based policy allows** the cloudtrail:LookupEvents action"*

That's an **implicit deny**. If the user had been getting the group's policies, the result would have been either **allowed** (signed in with MFA) or an **explicit deny** from `Require-MFA` (no MFA). An implicit deny meant no policy was reaching the user at all.

**Root cause:** policies were being attached to individual users, not through the group. I also found `AmazonEC2FullAccess` attached directly to one user, which went around the least-privilege design.

**Fix:** I removed the directly attached policies and confirmed in each user's **Permissions → Attached via** column that access now comes only from **Group SOC_Engineers**.

**Lesson:** reading the wording of a deny message (*"no identity-based policy allows"* vs. *"explicit deny in..."*) tells you where to look.

---

## Key concepts

- **Least privilege:** grant only what's needed, and use Access Advisor's last-accessed data to justify removing the rest.
- **Implicit deny vs. explicit deny vs. explicit allow:** everything is denied by default, an allow opens access, and an explicit deny overrides any allow.
- **Group-based access:** attach policies to groups, not individual users, so access is consistent and easy to review.
- **Roles over long-term keys:** roles issue temporary credentials (`ASIA...`) that expire, and each use is recorded in CloudTrail.
- **Defense in depth:** MFA is required at sign-in and again by the role's trust policy.

## Framework mapping

| Control | NIST CSF 2.0 | SOC 2 | CIS Controls v8 |
|---|---|---|---|
| Least-privilege group policy | PR.AA-05 | CC6.1, CC6.3 | 6.8 |
| Access review (Access Advisor) | PR.AA-05 | CC6.2, CC6.3 | 6.8 |
| MFA requirement | PR.AA-03 | CC6.1 | 6.5 |
| CloudTrail audit evidence | DE.CM-03 | CC7.2 | 8.2 |

## Next steps
- Add an IAM **password policy** and an **access key rotation** check.
- Federate **Microsoft Entra ID** to AWS IAM Identity Center over SAML 2.0 for single sign-on.
- Set up a CloudWatch alarm for `ConsoleLogin` events without MFA.

---

*All account IDs, IP addresses, access key IDs, and request IDs have been removed from this write-up and its screenshots.*
