"""
Cognito Pre Sign-up Lambda trigger.
Blocks personal email domains — only corporate/school emails allowed.
"""

BLOCKED_DOMAINS = {
    "gmail.com", "googlemail.com",
    "yahoo.com", "yahoo.co.uk", "yahoo.co.in", "ymail.com",
    "hotmail.com", "hotmail.co.uk", "hotmail.fr",
    "outlook.com", "outlook.in", "outlook.fr",
    "live.com", "live.co.uk",
    "icloud.com", "me.com", "mac.com",
    "aol.com",
    "protonmail.com", "proton.me",
    "mail.com", "inbox.com",
    "zoho.com", "zohomail.com",
    "gmx.com", "gmx.net",
    "fastmail.com", "fastmail.fm",
    "tutanota.com", "tutamail.com",
    "msn.com",
}


def handler(event, context):
    email = event["request"]["userAttributes"].get("email", "")
    domain = email.split("@")[-1].lower().strip()

    if domain in BLOCKED_DOMAINS:
        raise Exception(
            "Personal email addresses are not allowed. "
            "Please sign up with your corporate or school email."
        )

    return event
