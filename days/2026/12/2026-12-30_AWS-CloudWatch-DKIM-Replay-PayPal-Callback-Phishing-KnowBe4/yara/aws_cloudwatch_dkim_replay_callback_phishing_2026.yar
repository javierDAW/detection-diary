/*
  Title: AWS CloudWatch DKIM replay - PayPal callback phishing in saved messages
  Author: Jarmi
  Date: 2026-12-30
  Reference: KnowBe4 Threat Lab, AWS DKIM replay callback phishing campaign (2026-12-16)
  Scope:
  Verified (KnowBe4): DKIM domains, callback number, PayPal lure text, onmicrosoft.com recipient in the footer, relay domains.
  Generic hunting logic: how these strings are combined. No original message was available, so not tested on a real sample.
  Scan saved .eml or .msg files. Decode base64 and quoted-printable parts first, because encoding can hide the body text.
  The relay domains are historical (registered 2026-06-03 to 2026-07-01).
*/

rule AWS_CloudWatch_DKIM_Replay_Callback_Number
{
    meta:
        author = "Jarmi"
        description = "Saved message with the published callback number and PayPal text"
        date = "2026-12-30"
        reference = "https://blog.knowbe4.com/aws-dkim-replay-callback-phishing-campaign"
        confidence = "medium"
        family = "AWS-CloudWatch-DKIM-Replay"
    strings:
        $number = "1-810-627-8360" ascii wide
        $paypal = "PayPal" ascii wide nocase
    condition:
        filesize < 2MB and
        $number and $paypal
}

rule AWS_CloudWatch_DKIM_Replay_Relay_Domain
{
    meta:
        author = "Jarmi"
        description = "Saved message with an AWS DKIM signature and a published relay mailbox domain"
        date = "2026-12-30"
        reference = "https://blog.knowbe4.com/aws-dkim-replay-callback-phishing-campaign"
        confidence = "medium"
        family = "AWS-CloudWatch-DKIM-Replay"
    strings:
        $dkim_aws = /\bd=aws\.com\b/ ascii wide nocase
        $dkim_ses = /\bd=amazonses\.com\b/ ascii wide nocase
        $dom01 = "fashionablestylish.website" ascii wide nocase fullword
        $dom02 = "comprehensiveglobal.shop" ascii wide nocase fullword
        $dom03 = "practicaluseful.site" ascii wide nocase fullword
        $dom04 = "sophisticatedurbane.website" ascii wide nocase fullword
        $dom05 = "literateeducated.site" ascii wide nocase fullword
        $dom06 = "scholarlyacademic.site" ascii wide nocase fullword
        $dom07 = "educativepractical.shop" ascii wide nocase fullword
        $dom08 = "refinedevoloved.site" ascii wide nocase fullword
        $dom09 = "definitiveaccurate.store" ascii wide nocase fullword
        $dom10 = "brainyintelligent.space" ascii wide nocase fullword
        $dom11 = "glowingluminous.online" ascii wide nocase fullword
        $dom12 = "perspicaciouswise.site" ascii wide nocase fullword
        $dom13 = "scholarlyliterate.website" ascii wide nocase fullword
        $dom14 = "elegantgraceful.store" ascii wide nocase fullword
        $dom15 = "perceptiveacute.site" ascii wide nocase fullword
        $dom16 = "scholarlyliterate.store" ascii wide nocase fullword
        $dom17 = "modernnew.space" ascii wide nocase fullword
        $dom18 = "rationalintelligent.site" ascii wide nocase fullword
        $dom19 = "sophisticatedsmart.website" ascii wide nocase fullword
        $dom20 = "logicalvalid.site" ascii wide nocase fullword
        $dom21 = "instructiveinfo.site" ascii wide nocase fullword
        $dom22 = "resourcefullskilled.space" ascii wide nocase fullword
        $dom23 = "curriculareducational.site" ascii wide nocase fullword
        $dom24 = "convincingsound.space" ascii wide nocase fullword
        $dom25 = "contemplativewise.site" ascii wide nocase fullword
    condition:
        filesize < 2MB and
        ($dkim_aws or $dkim_ses) and
        ($dom01 or $dom02 or $dom03 or $dom04 or $dom05 or
         $dom06 or $dom07 or $dom08 or $dom09 or $dom10 or
         $dom11 or $dom12 or $dom13 or $dom14 or $dom15 or
         $dom16 or $dom17 or $dom18 or $dom19 or $dom20 or
         $dom21 or $dom22 or $dom23 or $dom24 or $dom25)
}

rule AWS_CloudWatch_DKIM_Replay_Broad_Hunt
{
    meta:
        author = "Jarmi"
        description = "Hunting rule: AWS-signed CloudWatch message with PayPal text and an onmicrosoft.com mailbox"
        date = "2026-12-30"
        reference = "https://blog.knowbe4.com/aws-dkim-replay-callback-phishing-campaign"
        confidence = "low"
        family = "AWS-CloudWatch-DKIM-Replay"
    strings:
        $dkim_aws = /\bd=aws\.com\b/ ascii wide nocase
        $dkim_ses = /\bd=amazonses\.com\b/ ascii wide nocase
        $cloudwatch = "CloudWatch" ascii wide nocase
        // The address form skips plain d=tenant.onmicrosoft.com header tags. Your own tenant can match: compare the mailbox by hand.
        $mailbox = /@[a-z0-9-]{1,63}\.onmicrosoft\.com/ ascii wide nocase
        $paypal = "PayPal" ascii wide nocase
    condition:
        filesize < 2MB and
        ($dkim_aws or $dkim_ses) and
        $cloudwatch and $mailbox and $paypal
}
