"""How dangerous each key of a scan is, and whether it still works.

    identify(value, hints)        -> the provider a key belongs to (or None)
    live_check(value, provider)   -> a read-only request to that provider (opt-in, consented)
    assess(item, live, is_app)    -> danger 0..10, level, damage and the reasons

Every provider in PROVIDERS names the request that proves a key works without changing
anything: a model list, the account or the balance it can see. The request goes only to the
provider's own fixed address, never follows a redirect, sends the key the way the provider
expects (header, never in a URL that a proxy logs, except where the provider requires it),
and the key is removed from everything that is kept. A key that no request can test (a
password, a private key, a webhook that would post a message) is assessed from what it is
and where it was found, so that every key of a scan gets a result.

The danger score combines the severity of the finding, what a working key of that provider
lets an attacker do (the provider's weight and kinds of damage), where the key was found
(in an app package anyone can download, in source code, in test code) and the result of the
live check (works, restricted, rejected).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

Pair = Tuple[str, str]
TIMEOUT = 15
MAX_BODY = 65536
USER_AGENT = "SecureCodeAnalyzer-KeyCheck/1.0"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # never follow a redirect
        return None


# kinds of damage a working key allows (English, Arabic)
DAMAGE: Dict[str, Pair] = {
    "billing": ("Costs: paid requests are billed to the owner",
                "تكاليف: الطلبات المدفوعة تُحسب على صاحب الحساب"),
    "data": ("Data: stored files, records or messages can be read",
             "البيانات: يمكن قراءة الملفات أو السجلات أو الرسائل المخزّنة"),
    "write": ("Changes: data can be changed or deleted", "التغيير: يمكن تعديل البيانات أو حذفها"),
    "account": ("Account: settings, users or other keys can be managed",
                "الحساب: يمكن إدارة الإعدادات أو المستخدمين أو المفاتيح الأخرى"),
    "messaging": ("Messages: messages, e-mails or SMS can be sent in the owner's name",
                  "الرسائل: يمكن إرسال رسائل أو بريد أو SMS باسم صاحب الحساب"),
    "money": ("Money: payments, refunds or payouts can be read or made",
              "المال: يمكن قراءة المدفوعات أو الاستردادات أو التحويلات أو إجراؤها"),
    "code": ("Code: repositories and packages can be read or changed (supply chain)",
             "الكود: يمكن قراءة المستودعات والحزم أو تغييرها (سلسلة التوريد)"),
    "infrastructure": ("Infrastructure: servers, storage or DNS can be controlled",
                       "البنية التحتية: يمكن التحكم في الخوادم أو التخزين أو DNS"),
    "identity": ("Identity: users can be impersonated or tokens signed",
                 "الهوية: يمكن انتحال المستخدمين أو توقيع الرموز"),
    "privacy": ("Privacy: personal data of users can be exposed",
                "الخصوصية: يمكن كشف البيانات الشخصية للمستخدمين"),
    "quota": ("Quota: the free quota can be used up, the service stops for real users",
              "الحصة: يمكن استنفاد الحصة فتتوقف الخدمة عن المستخدمين الحقيقيين"),
}


@dataclass(frozen=True)
class Check:
    """A read-only request that proves a key works. `auth`: bearer | header:<Name> |
    query:<param> | basic:<user> (the key is the password) | basic_key (the key is the user)
    | path ({key} in the URL path). `ok`: a JSON field that must be in a 200 reply."""
    url: str
    auth: str = "bearer"
    method: str = "GET"
    headers: Tuple[Tuple[str, str], ...] = ()
    ok: str = ""
    what: str = "lists what the key can see"


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    category: str                  # ai, code, cloud, payment, messaging, email, maps, data ...
    value: str                     # the whole value matches this ("" = by name only)
    names: str                     # rule id, title, service or variable name matches this
    impact: Pair                   # what an attacker can do with a working key
    damage: Tuple[str, ...]
    weight: int = 2                # 1 low, 2 high, 3 very high harm when it works
    check: Optional[Check] = None
    delegate: str = ""             # tested by another module: google | token
    no_check: Pair = ("", "")      # why there is no live test
    docs: str = ""
    _value: Any = field(default=None, compare=False, repr=False)
    _names: Any = field(default=None, compare=False, repr=False)

    def value_re(self):
        if self._value is None and self.value:
            object.__setattr__(self, "_value", re.compile(self.value))
        return self._value

    def names_re(self):
        if self._names is None and self.names:
            object.__setattr__(self, "_names", re.compile(self.names, re.IGNORECASE))
        return self._names


AI_IMPACT = ("Run model requests billed to the owner's account (often hundreds of dollars a "
             "day once the key is shared), and read what the account stores.",
             "تشغيل طلبات النماذج على حساب صاحب المفتاح (غالباً مئات الدولارات يومياً بعد نشر "
             "المفتاح)، وقراءة ما يخزنه الحساب.")
NO_FREE_CHECK = ("The provider has no read-only request that proves a key works without "
                 "spending credit, so the key is assessed without a live test.",
                 "لا يوفر المزوّد طلب قراءة يثبت عمل المفتاح دون استهلاك رصيد، فيُقيَّم المفتاح دون "
                 "اختبار حي.")


def _ai(pid: str, name: str, value: str, names: str, check: Optional[Check], extra: str = "",
        extra_ar: str = "", damage: Tuple[str, ...] = ("billing", "data", "quota"),
        weight: int = 3, docs: str = "") -> Provider:
    impact = (AI_IMPACT[0] + (" " + extra if extra else ""),
              AI_IMPACT[1] + (" " + extra_ar if extra_ar else ""))
    return Provider(pid, name, "ai", value, names, impact, damage, weight, check,
                    no_check=NO_FREE_CHECK if check is None else ("", ""), docs=docs)


PROVIDERS: Tuple[Provider, ...] = (
    # ------------------------------------------------------------------ AI model providers
    _ai("openai", "OpenAI", r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}",
        r"openai|chatgpt|\bgpt", Check("https://api.openai.com/v1/models", ok="data"),
        "Files, assistants, vector stores and fine-tunes can be read; an admin key manages "
        "the whole organization.",
        "يمكن قراءة الملفات والمساعدين ومخازن المتجهات والنماذج المخصصة؛ ومفتاح المسؤول يدير "
        "المؤسسة كلها.", docs="https://platform.openai.com/docs/api-reference/models/list"),
    _ai("anthropic", "Anthropic", r"sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,}",
        r"anthropic|claude",
        Check("https://api.anthropic.com/v1/models", auth="header:x-api-key",
              headers=(("anthropic-version", "2023-06-01"),), ok="data"),
        "An admin key manages workspaces, members and other keys.",
        "ومفتاح المسؤول يدير مساحات العمل والأعضاء والمفاتيح الأخرى.",
        docs="https://docs.anthropic.com/en/api/models-list"),
    _ai("groq", "Groq", r"gsk_[A-Za-z0-9]{48,56}", r"groq",
        Check("https://api.groq.com/openai/v1/models", ok="data"),
        docs="https://console.groq.com/docs/models"),
    _ai("xai", "xAI (Grok)", r"xai-[A-Za-z0-9]{60,100}", r"\bxai\b|grok",
        Check("https://api.x.ai/v1/api-key", what="reads the key's own status"),
        docs="https://docs.x.ai/docs/api-reference"),
    _ai("openrouter", "OpenRouter", r"sk-or-v1-[a-f0-9]{64}", r"openrouter",
        Check("https://openrouter.ai/api/v1/key", ok="data",
              what="reads the key's credit limit and usage"),
        "One key reaches hundreds of paid models.", "مفتاح واحد يصل إلى مئات النماذج المدفوعة.",
        docs="https://openrouter.ai/docs/api-reference/api-keys/get-current-api-key"),
    _ai("deepseek", "DeepSeek", r"sk-[a-f0-9]{32}", r"deepseek",
        Check("https://api.deepseek.com/user/balance", ok="balance_infos",
              what="reads the account balance"),
        docs="https://api-docs.deepseek.com/api/get-user-balance"),
    _ai("mistral", "Mistral AI", r"[A-Za-z0-9]{32}", r"mistral",
        Check("https://api.mistral.ai/v1/models", ok="data"),
        docs="https://docs.mistral.ai/api/"),
    _ai("cohere", "Cohere", r"[A-Za-z0-9]{40}", r"cohere",
        Check("https://api.cohere.com/v1/models", ok="models"),
        docs="https://docs.cohere.com/reference/list-models"),
    _ai("huggingface", "Hugging Face", r"(?:hf_|api_org_)[A-Za-z]{30,40}",
        r"hugging ?face|\bhf_",
        Check("https://huggingface.co/api/whoami-v2", ok="name",
              what="reads the account the token belongs to"),
        "A write token can push models and datasets (supply chain).",
        "ورمز الكتابة يستطيع رفع نماذج وبيانات (سلسلة التوريد).",
        damage=("billing", "data", "code"), docs="https://huggingface.co/docs/hub/api"),
    _ai("replicate", "Replicate", r"r8_[A-Za-z0-9]{37}", r"replicate",
        Check("https://api.replicate.com/v1/account", ok="username"),
        docs="https://replicate.com/docs/reference/http#accounts.get"),
    _ai("perplexity", "Perplexity", r"pplx-[A-Za-z0-9]{48}", r"perplexity|pplx", None),
    _ai("together", "Together AI", r"tgp_v1_[A-Za-z0-9_-]{40,}|[a-f0-9]{64}", r"together",
        Check("https://api.together.xyz/v1/models"),
        docs="https://docs.together.ai/reference/models-1"),
    _ai("fireworks", "Fireworks AI", r"fw_[A-Za-z0-9]{20,40}", r"fireworks",
        Check("https://api.fireworks.ai/inference/v1/models", ok="data"),
        docs="https://docs.fireworks.ai/api-reference/list-models"),
    _ai("elevenlabs", "ElevenLabs", r"sk_[a-f0-9]{48}", r"eleven ?labs",
        Check("https://api.elevenlabs.io/v1/user", auth="header:xi-api-key",
              ok="subscription", what="reads the account and its credit"),
        "Voices can be cloned and speech generated in the owner's name.",
        "يمكن استنساخ الأصوات وتوليد الكلام باسم صاحب الحساب.",
        damage=("billing", "data", "identity"), docs="https://elevenlabs.io/docs/api-reference/user/get"),
    _ai("langsmith", "LangSmith", r"lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}", r"langsmith",
        Check("https://api.smith.langchain.com/api/v1/sessions?limit=1",
              auth="header:x-api-key", what="lists one tracing project"),
        "The traces hold every prompt and answer, often with user data.",
        "تحتوي السجلات على كل طلب وإجابة، وغالباً بيانات المستخدمين.",
        damage=("data", "privacy"), weight=2),
    _ai("pinecone", "Pinecone", r"pcsk_[A-Za-z0-9_]{50,100}", r"pinecone",
        Check("https://api.pinecone.io/indexes", auth="header:Api-Key",
              headers=(("X-Pinecone-API-Version", "2024-07"),), ok="indexes"),
        "Indexes with embeddings of private documents can be read, changed or deleted.",
        "يمكن قراءة الفهارس التي تحتوي تمثيلات الوثائق الخاصة أو تغييرها أو حذفها.",
        damage=("data", "write", "billing")),
    _ai("azure_openai", "Azure OpenAI", r"[a-f0-9]{32}|[A-Za-z0-9]{84}", r"azure.{0,12}openai",
        None),
    _ai("speech", "Speech AI (Deepgram, AssemblyAI)", r"[a-f0-9]{32}|[a-f0-9]{40}",
        r"deepgram|assembly ?ai|voice-stt|speech ai", None),
    # ------------------------------------------------------------------ Google, Firebase
    Provider("google", "Google API key", "google", r"AIza[0-9A-Za-z_-]{35}",
             r"google|gemini|firebase|maps|\baiza",
             ("Call every Google API the key is not restricted for, billed to the project "
              "(Maps, Gemini, Translate ...), and use the quota of the app's users.",
              "استدعاء كل واجهة Google غير مقيَّدة للمفتاح على حساب المشروع (الخرائط و Gemini "
              "والترجمة ...) واستهلاك حصة مستخدمي التطبيق."),
             ("billing", "quota"), 2, delegate="google",
             docs="https://cloud.google.com/docs/authentication/api-keys"),
    Provider("fcm_legacy", "Firebase Cloud Messaging server key", "messaging",
             r"AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}", r"fcm|server.?key|firebase",
             ("Send push notifications to every user of the app (the legacy API was shut "
              "down in 2024, but the key may still work elsewhere).",
              "إرسال إشعارات إلى كل مستخدمي التطبيق (أُوقفت الواجهة القديمة في 2024 لكن قد يعمل "
              "المفتاح في مكان آخر)."),
             ("messaging",), 2,
             no_check=("The legacy FCM API was shut down; sending a test would push a message.",
                       "أُوقفت واجهة FCM القديمة؛ والاختبار يعني إرسال إشعار فعلي.")),
    # ------------------------------------------------------------------ code and devops
    Provider("github", "GitHub", "code", r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
             r"github",
             ("Read and push code, change workflows and secrets of every repository the "
              "token reaches (supply chain attack).",
              "قراءة الكود ودفعه وتغيير سير العمل والأسرار في كل مستودع يصل إليه الرمز (هجوم "
              "سلسلة التوريد)."), ("code", "data", "account"), 3, delegate="token"),
    Provider("gitlab", "GitLab", "code", r"glpat-[A-Za-z0-9_-]{20,}", r"gitlab",
             ("Read and push code and change CI/CD of the projects the token reaches.",
              "قراءة الكود ودفعه وتغيير CI/CD في المشاريع التي يصل إليها الرمز."),
             ("code", "data"), 3, delegate="token"),
    Provider("npm", "npm", "code", r"npm_[A-Za-z0-9]{36}", r"\bnpm",
             ("Publish new versions of the owner's packages: malware reaches everyone who "
              "installs them.", "نشر إصدارات جديدة من حزم صاحب الحساب: تصل البرمجيات الخبيثة لكل "
                                "من يثبّتها."), ("code",), 3,
             Check("https://registry.npmjs.org/-/whoami", ok="username")),
    Provider("digitalocean", "DigitalOcean", "cloud", r"dop_v1_[a-f0-9]{64}", r"digitalocean",
             ("Create, read and destroy droplets, databases and storage of the account.",
              "إنشاء الخوادم وقواعد البيانات والتخزين في الحساب وقراءتها وحذفها."),
             ("infrastructure", "billing", "data", "write"), 3,
             Check("https://api.digitalocean.com/v2/account", ok="account")),
    Provider("cloudflare", "Cloudflare", "cloud", r"[A-Za-z0-9_-]{40}", r"cloudflare",
             ("Change DNS, firewall and cache of the zones the token reaches: traffic can be "
              "redirected.", "تغيير DNS والجدار الناري والتخزين المؤقت للنطاقات: يمكن تحويل "
                             "حركة المرور."), ("infrastructure", "write"), 3,
             Check("https://api.cloudflare.com/client/v4/user/tokens/verify", ok="result")),
    Provider("postman", "Postman", "code", r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}", r"postman",
             ("Read collections and environments, which often hold more keys.",
              "قراءة المجموعات والبيئات التي تحتوي غالباً مفاتيح أخرى."), ("data", "account"), 2,
             Check("https://api.getpostman.com/me", auth="header:X-Api-Key", ok="user")),
    Provider("notion", "Notion", "data", r"(?:secret_|ntn_)[A-Za-z0-9]{40,50}", r"notion",
             ("Read and change the pages and databases shared with the integration.",
              "قراءة الصفحات وقواعد البيانات المشتركة مع التكامل وتعديلها."),
             ("data", "write", "privacy"), 2,
             Check("https://api.notion.com/v1/users/me",
                   headers=(("Notion-Version", "2022-06-28"),), ok="object")),
    Provider("airtable", "Airtable", "data", r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}", r"airtable",
             ("Read and change the bases the token reaches.",
              "قراءة القواعد التي يصل إليها الرمز وتعديلها."), ("data", "write", "privacy"), 2,
             Check("https://api.airtable.com/v0/meta/whoami", ok="id")),
    Provider("heroku", "Heroku", "cloud",
             r"(?:HRKU-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", r"heroku",
             ("Deploy code, read config vars (more secrets) and scale apps billed to the owner.",
              "نشر الكود وقراءة متغيرات الإعداد (أسرار أخرى) وتوسيع التطبيقات على حساب المالك."),
             ("infrastructure", "data", "billing"), 3,
             Check("https://api.heroku.com/account",
                   headers=(("Accept", "application/vnd.heroku+json; version=3"),), ok="email")),
    # ------------------------------------------------------------------ payment
    Provider("stripe", "Stripe", "payment", r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}", r"stripe",
             ("Read customers and payments, create refunds and payouts: direct financial "
              "loss.", "قراءة العملاء والمدفوعات وإنشاء استردادات وتحويلات: خسارة مالية مباشرة."),
             ("money", "privacy", "data"), 3,
             Check("https://api.stripe.com/v1/balance", ok="available",
                   what="reads the account balance")),
    Provider("square", "Square", "payment", r"(?:EAAA|sq0atp-)[A-Za-z0-9_-]{22,60}", r"square",
             ("Read payments and customers and take or refund payments.",
              "قراءة المدفوعات والعملاء وتحصيل المدفوعات أو استردادها."), ("money", "privacy"), 3,
             Check("https://connect.squareup.com/v2/locations", ok="locations")),
    Provider("paypal", "PayPal / Braintree", "payment", "", r"paypal|braintree",
             ("Read transactions and make payments or refunds with the merchant account.",
              "قراءة المعاملات وإجراء مدفوعات أو استردادات بحساب التاجر."), ("money", "privacy"), 3,
             no_check=("A PayPal check needs both the client id and the secret.",
                       "يحتاج اختبار PayPal إلى معرّف العميل والسر معاً.")),
    # ------------------------------------------------------------------ messaging and e-mail
    Provider("slack", "Slack", "messaging", r"xox[baprs]-[A-Za-z0-9-]{10,}", r"slack",
             ("Read channels and messages and post in the workspace's name.",
              "قراءة القنوات والرسائل والنشر باسم مساحة العمل."), ("messaging", "data", "privacy"),
             3, delegate="token"),
    Provider("telegram", "Telegram bot", "messaging", r"\d{6,12}:AA[A-Za-z0-9_-]{31,40}",
             r"telegram",
             ("Control the bot: read the messages users send it and message them in its name.",
              "التحكم في البوت: قراءة الرسائل المرسلة إليه ومراسلة المستخدمين باسمه."),
             ("messaging", "privacy"), 2,
             Check("https://api.telegram.org/bot{key}/getMe", auth="path", ok="result")),
    Provider("discord", "Discord bot", "messaging",
             r"[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}", r"discord",
             ("Control the bot in every server it joined: read and send messages, manage "
              "members if allowed.", "التحكم في البوت في كل خادم انضم إليه: قراءة الرسائل "
                                     "وإرسالها وإدارة الأعضاء إن سُمح."),
             ("messaging", "data"), 2,
             Check("https://discord.com/api/v10/users/@me", auth="header:Authorization:Bot ",
                   ok="id")),
    Provider("webhook", "Chat webhook (Slack, Discord, Teams)", "messaging", "",
             r"webhook|hooks\.slack|discord.*webhook|office",
             ("Post messages, links and phishing in the channel in the app's name.",
              "نشر رسائل وروابط وتصيّد في القناة باسم التطبيق."), ("messaging",), 2,
             no_check=("Testing a webhook means posting a message, so it is not tested.",
                       "اختبار الـ webhook يعني نشر رسالة، لذلك لا يُختبر.")),
    Provider("sendgrid", "SendGrid", "email", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
             r"sendgrid",
             ("Send e-mail from the owner's verified domains (phishing that passes SPF/DKIM).",
              "إرسال بريد من نطاقات المالك الموثّقة (تصيّد يتجاوز SPF/DKIM)."),
             ("messaging", "data", "billing"), 3,
             Check("https://api.sendgrid.com/v3/scopes", ok="scopes",
                   what="lists the key's permissions")),
    Provider("mailgun", "Mailgun", "email", r"key-[a-f0-9]{32}|[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}",
             r"mailgun",
             ("Send e-mail from the owner's domains and read the logs of sent mail.",
              "إرسال بريد من نطاقات المالك وقراءة سجلات البريد المرسل."),
             ("messaging", "privacy"), 3,
             Check("https://api.mailgun.net/v3/domains", auth="basic:api", ok="items")),
    Provider("twilio", "Twilio", "messaging", r"SK[a-f0-9]{32}|[a-f0-9]{32}", r"twilio",
             ("Send SMS and make calls billed to the owner (toll fraud), read message logs.",
              "إرسال SMS وإجراء مكالمات على حساب المالك (احتيال)، وقراءة سجلات الرسائل."),
             ("messaging", "billing", "privacy"), 3,
             no_check=("A Twilio check needs the account SID together with the token.",
                       "يحتاج اختبار Twilio إلى معرّف الحساب مع الرمز.")),
    # ------------------------------------------------------------------ maps
    Provider("mapbox", "Mapbox", "maps", r"(?:pk|sk|tk)\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
             r"mapbox",
             ("Use the map quota billed to the owner; a secret (sk.) token can also change "
              "styles, datasets and tokens.", "استهلاك حصة الخرائط على حساب المالك؛ والرمز السري "
                                             "(sk.) يغيّر الأنماط والبيانات والرموز أيضاً."),
             ("billing", "quota"), 1,
             Check("https://api.mapbox.com/tokens/v2", auth="query:access_token", ok="code",
                   what="asks Mapbox whether the token is valid")),
    # ------------------------------------------------------------------ cloud
    Provider("aws", "Amazon Web Services", "cloud", r"(?:AKIA|ASIA)[0-9A-Z]{16}",
             r"\baws\b|amazon|\bakia",
             ("With its secret key: everything the IAM user may do (S3 data, servers, "
              "billing), often far more than the app needs.",
              "مع المفتاح السري: كل ما يُسمح لمستخدم IAM (بيانات S3 والخوادم والفواتير)، وغالباً "
              "أكثر بكثير مما يحتاجه التطبيق."),
             ("infrastructure", "data", "billing", "write"), 3,
             no_check=("An AWS access key id alone cannot be tested: the secret key is needed.",
                       "لا يمكن اختبار معرّف مفتاح AWS وحده: يلزم المفتاح السري.")),
    Provider("supabase", "Supabase", "data", "", r"supabase|service_role|sb_secret",
             ("A service_role or secret key bypasses Row Level Security: every table can be "
              "read and changed.", "مفتاح service_role أو المفتاح السري يتجاوز Row Level "
                                   "Security: يمكن قراءة كل جدول وتعديله."),
             ("data", "write", "privacy"), 3,
             no_check=("Testing needs the project address and would read the database.",
                       "يحتاج الاختبار إلى عنوان المشروع وسيقرأ قاعدة البيانات.")),
    Provider("azure", "Microsoft Azure", "cloud", "", r"azure|accountkey|sharedaccess",
             ("Access the storage account or service the key belongs to.",
              "الوصول إلى حساب التخزين أو الخدمة التي يعود إليها المفتاح."),
             ("data", "write", "infrastructure"), 3,
             no_check=("Azure keys are tested with their account name and endpoint.",
                       "تُختبر مفاتيح Azure مع اسم الحساب والعنوان.")),
    Provider("sentry", "Sentry", "monitoring", r"sntry[us]_[A-Za-z0-9_=+/-]{40,}", r"sentry",
             ("Read the error reports of the projects, which hold stack traces and user data.",
              "قراءة تقارير الأخطاء التي تحتوي تتبّع الأخطاء وبيانات المستخدمين."),
             ("data", "privacy"), 2,
             no_check=("The auth token is assessed without a request.",
                       "يُقيَّم الرمز دون طلب.")),
)
BY_ID = {p.id: p for p in PROVIDERS}

# formats that name their provider on their own (a fixed prefix or marker); the others
# (32 or 40 letters, a UUID, a hex string) are only recognised next to the provider's name
ALONE: Tuple[Tuple[str, str], ...] = (
    ("openai", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}"
               r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    ("anthropic", r"sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{80,}"),
    ("openrouter", r"sk-or-v1-[a-f0-9]{64}"),
    ("groq", r"gsk_[A-Za-z0-9]{48,56}"), ("xai", r"xai-[A-Za-z0-9]{60,100}"),
    ("huggingface", r"(?:hf_|api_org_)[A-Za-z]{30,40}"), ("replicate", r"r8_[A-Za-z0-9]{37}"),
    ("perplexity", r"pplx-[A-Za-z0-9]{48}"), ("together", r"tgp_v1_[A-Za-z0-9_-]{40,}"),
    ("fireworks", r"fw_[A-Za-z0-9]{20,40}"), ("elevenlabs", r"sk_[a-f0-9]{48}"),
    ("langsmith", r"lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}"),
    ("pinecone", r"pcsk_[A-Za-z0-9_]{50,100}"), ("google", r"AIza[0-9A-Za-z_-]{35}"),
    ("fcm_legacy", r"AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{100,}"),
    ("github", r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}"),
    ("gitlab", r"glpat-[A-Za-z0-9_-]{20,}"), ("npm", r"npm_[A-Za-z0-9]{36}"),
    ("digitalocean", r"dop_v1_[a-f0-9]{64}"), ("postman", r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}"),
    ("notion", r"(?:secret_|ntn_)[A-Za-z0-9]{40,50}"),
    ("airtable", r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}"),
    ("stripe", r"[sr]k_(?:live|test)_[A-Za-z0-9]{20,}"),
    ("square", r"(?:EAAA|sq0atp-)[A-Za-z0-9_-]{22,60}"),
    ("slack", r"xox[baprs]-[A-Za-z0-9-]{10,}"), ("telegram", r"\d{6,12}:AA[A-Za-z0-9_-]{31,40}"),
    ("sendgrid", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), ("mailgun", r"key-[a-f0-9]{32}"),
    ("mapbox", r"(?:pk|sk|tk)\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("aws", r"(?:AKIA|ASIA)[0-9A-Z]{16}"), ("sentry", r"sntry[us]_[A-Za-z0-9_=+/-]{40,}"),
)
_ALONE = tuple((pid, re.compile(pattern)) for pid, pattern in ALONE)

# kinds of keys that are not a service credential: assessed from what they are
STATIC_KINDS: Dict[str, Tuple[Pair, Tuple[str, ...], int, Pair]] = {
    "private_key": (("Whoever has a private key can sign as its owner, decrypt what was sent "
                     "to it or log in where the key is trusted (servers, TLS, JWT, Git).",
                     "من يملك المفتاح الخاص يستطيع التوقيع باسم صاحبه وفك ما أُرسل إليه أو الدخول "
                     "حيث يُوثق بالمفتاح (خوادم، TLS، JWT، Git)."),
                    ("identity", "data", "infrastructure"), 3,
                    ("A private key has no service to ask; its danger depends on where it is "
                     "trusted.", "لا توجد خدمة يُسأل عنها المفتاح الخاص؛ خطورته تعتمد على مكان "
                                 "الوثوق به.")),
    "password": (("Log in as the account wherever the password is used (database, admin "
                  "panel, API), and on other services if it is reused.",
                  "الدخول بالحساب حيث تُستخدم كلمة المرور (قاعدة بيانات، لوحة إدارة، API)، "
                  "وفي خدمات أخرى إن أُعيد استخدامها."),
                 ("data", "account", "write"), 3,
                 ("A password is never sent to a guessed server.",
                  "لا تُرسل كلمة المرور أبداً إلى خادم مُخمَّن.")),
    "jwt": (("Call the API as the user or role written in the token until it expires.",
             "استدعاء الواجهة بصفة المستخدم أو الدور المكتوب في الرمز حتى ينتهي."),
            ("identity", "data"), 2,
            ("The token is read (its claims and expiry), not sent anywhere.",
             "يُقرأ الرمز (ادعاءاته وتاريخ انتهائه) ولا يُرسل إلى أي مكان.")),
    "crypto": (("Decrypt the data the app encrypts with it, or forge encrypted data.",
                "فك تشفير البيانات التي يشفّرها التطبيق به أو تزوير بيانات مشفّرة."),
               ("data", "privacy"), 2,
               ("An encryption key is not a service credential.",
                "مفتاح التشفير ليس اعتماداً لخدمة.")),
    "signing": (("Sign app updates as the developer if the keystore leaks too.",
                 "توقيع تحديثات التطبيق باسم المطوّر إن تسرّب ملف المفاتيح أيضاً."),
                ("code", "identity"), 3,
                ("Signing passwords are assessed without a request.",
                 "تُقيَّم كلمات مرور التوقيع دون طلب.")),
    "generic": (("Use the service the key belongs to as the app does.",
                 "استخدام الخدمة التي يعود إليها المفتاح كما يفعل التطبيق."),
                ("data",), 2,
                ("The service of this key is not known, so it is not sent anywhere.",
                 "خدمة هذا المفتاح غير معروفة، لذلك لا يُرسل إلى أي مكان.")),
}

SEVERITY_BASE = {"critical": 8.5, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}
LEVELS = ((9.0, "critical"), (7.0, "high"), (4.5, "medium"), (2.0, "low"), (0.0, "info"))
STATUS_TEXT: Dict[str, Pair] = {
    "valid": ("The key works: the service accepted it from outside the app.",
              "المفتاح يعمل: قبلته الخدمة من خارج التطبيق."),
    "restricted": ("The service knows the key but refused this request: it works with limits.",
                   "تعرف الخدمة المفتاح لكنها رفضت هذا الطلب: يعمل بقيود."),
    "invalid": ("The service rejected the key: revoked, expired or not complete.",
                "رفضت الخدمة المفتاح: ملغى أو منتهي أو غير مكتمل."),
    "error": ("No conclusion: the request failed or the reply was unclear.",
              "لا نتيجة: فشل الطلب أو كان الرد غير واضح."),
    "not_testable": ("Not tested live; assessed from what the key is and where it is.",
                     "لم يُختبر حياً؛ قُيّم بحسب نوعه ومكانه."),
    "untested": ("Not tested yet.", "لم يُختبر بعد."),
}


# ---------------------------------------------------------------------- identification
def identify(value: str, hints: Sequence[str] = ()) -> Optional[Provider]:
    """The provider of a key: its value format first (prefixed formats), then the names
    around it (rule id, title, service, variable) for formats without a prefix."""
    words = " ".join(h for h in hints if h)
    value = value or ""
    named = [p for p in PROVIDERS if p.names_re() and p.names_re().search(words)]
    # a provider named next to the value whose format fits wins (Mistral, Cohere, Azure ...)
    for provider in named:
        if not provider.value or (value and provider.value_re().fullmatch(value)):
            return provider
    if value:
        for provider_id, pattern in _ALONE:
            if pattern.fullmatch(value):
                return BY_ID[provider_id]
    return named[0] if named else None


def static_kind(item: Mapping[str, Any]) -> str:
    advice = str(item.get("advice") or "")
    service = str(item.get("service") or "").lower()
    if advice == "private_key" or "private key" in service:
        return "private_key"
    if advice in ("password",) or service == "password":
        return "password"
    if advice in ("jwt", "service_role") or "json web token" in service:
        return "jwt"
    if advice == "crypto" or service == "encryption":
        return "crypto"
    if advice == "signing" or service == "app signing":
        return "signing"
    return "generic"


# ---------------------------------------------------------------------- live checks
def _redact(text: str, value: str) -> str:
    if not value:
        return text
    return text.replace(value, "[key]").replace(quote(value, safe=""), "[key]")


def live_check(value: str, provider: Provider, opener=None) -> Dict[str, Any]:
    """One read-only request to the provider. Returns the evidence with
    status valid | restricted | invalid | error (and never the key itself)."""
    check = provider.check
    if check is None or not value:
        raise ValueError("No live check for %s" % provider.name)
    url, headers = check.url, {"User-Agent": USER_AGENT, "Accept": "application/json"}
    auth = check.auth
    if auth == "bearer":
        headers["Authorization"] = "Bearer " + value
    elif auth.startswith("header:"):
        name, _, prefix = auth[len("header:"):].partition(":")
        headers[name] = prefix + value
    elif auth.startswith("query:"):
        url += ("&" if "?" in url else "?") + auth[len("query:"):] + "=" + quote(value, safe="")
    elif auth.startswith("basic:"):
        token = base64.b64encode(("%s:%s" % (auth[len("basic:"):], value)).encode()).decode()
        headers["Authorization"] = "Basic " + token
    elif auth == "path":
        url = url.replace("{key}", quote(value, safe=":"))
    for name, text in check.headers:
        headers[name] = text
    host = urlsplit(url).hostname or ""
    evidence: Dict[str, Any] = {
        "provider": provider.id, "service": provider.name, "operation": check.what,
        "endpoint": _redact(url.split("?")[0], value), "host": host, "method": check.method,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "key_sha256": hashlib.sha256(value.encode()).hexdigest(), "status": "error",
        "docs": provider.docs}
    request = Request(url, method=check.method, headers=headers)
    opener = opener or build_opener(_NoRedirect)
    try:
        try:
            response = opener.open(request, timeout=TIMEOUT)
        except HTTPError as exc:
            response = exc
        with response:
            code = int(getattr(response, "code", 0) or 0)
            raw = response.read(MAX_BODY + 1)
        evidence["http_status"] = code
        body = _redact(raw[:MAX_BODY].decode("utf-8", "replace"), value)
        evidence["response_excerpt"] = body[:600]
        payload: Any = None
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if code == 200 and (not check.ok or (isinstance(payload, dict) and check.ok in payload)):
            evidence["status"] = "valid"
            evidence["account"] = _account_facts(provider.id, payload)
        elif code in (401,) or (code == 404 and auth == "path") or (
                code == 400 and provider.id in ("telegram",)):
            evidence["status"] = "invalid"
        elif code == 403:
            evidence["status"] = "restricted"
        elif code == 429:
            evidence["status"] = "error"
            evidence["reason"] = "Rate limited by the provider; try again later."
        elif code == 200:
            evidence["status"] = "error"
            evidence["reason"] = "The reply did not have the expected content."
        else:
            evidence["reason"] = "HTTP %d" % code
    except (OSError, URLError, ValueError) as exc:
        evidence["reason"] = "Network or TLS failure: %s" % type(exc).__name__
    return evidence


def _account_facts(provider_id: str, payload: Any) -> Dict[str, Any]:
    """A few facts of the reply that tell how much the key can do (never secrets)."""
    if not isinstance(payload, dict):
        return {}
    facts: Dict[str, Any] = {}
    data = payload.get("data")
    if isinstance(data, list):
        facts["items"] = len(data)
        names = [str(d.get("id")) for d in data[:8] if isinstance(d, dict) and d.get("id")]
        if names:
            facts["examples"] = names
    if provider_id == "openrouter" and isinstance(data, dict):
        for name in ("label", "limit", "usage", "is_free_tier", "limit_remaining"):
            if name in data:
                facts[name] = data[name]
    if provider_id == "huggingface":
        facts.update({k: payload[k] for k in ("name", "type") if k in payload})
        auth = payload.get("auth") if isinstance(payload.get("auth"), dict) else {}
        token = auth.get("accessToken") if isinstance(auth.get("accessToken"), dict) else {}
        if token.get("role"):
            facts["role"] = token["role"]
    if provider_id in ("stripe",) and isinstance(payload.get("available"), list):
        facts["currencies"] = sorted({str(a.get("currency")) for a in payload["available"]
                                      if isinstance(a, dict)})
        facts["livemode"] = payload.get("livemode")
    if provider_id == "deepseek":
        facts["is_available"] = payload.get("is_available")
    if provider_id == "sendgrid" and isinstance(payload.get("scopes"), list):
        facts["scopes"] = len(payload["scopes"])
        facts["can_send_mail"] = "mail.send" in payload["scopes"]
    if provider_id == "elevenlabs" and isinstance(payload.get("subscription"), dict):
        sub = payload["subscription"]
        facts.update({k: sub[k] for k in ("tier", "character_count", "character_limit")
                      if k in sub})
    for name in ("username", "login", "email"):
        if isinstance(payload.get(name), str):
            facts["account"] = "%s…" % payload[name][:3]        # who, without the full name
    return facts


# ---------------------------------------------------------------------- AWS (key pair)
def aws_check(access_key: str, secret_key: str, opener=None) -> Dict[str, Any]:
    """STS GetCallerIdentity, signed with Signature Version 4: needs no permission and
    changes nothing; it only says which account and user the key pair belongs to."""
    now = datetime.now(timezone.utc)
    amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    region, service, host = "us-east-1", "sts", "sts.amazonaws.com"
    body = "Action=GetCallerIdentity&Version=2011-06-15"
    payload_hash = hashlib.sha256(body.encode()).hexdigest()
    canonical = "\n".join(["POST", "/", "", "content-type:application/x-www-form-urlencoded",
                           "host:" + host, "x-amz-date:" + amz_date, "",
                           "content-type;host;x-amz-date", payload_hash])
    scope = "%s/%s/%s/aws4_request" % (date, region, service)
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])

    def sign(key: bytes, text: str) -> bytes:
        return hmac.new(key, text.encode(), hashlib.sha256).digest()
    signing = sign(sign(sign(sign(("AWS4" + secret_key).encode(), date), region), service),
                   "aws4_request")
    signature = hmac.new(signing, to_sign.encode(), hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/x-www-form-urlencoded", "X-Amz-Date": amz_date,
               "Accept": "application/json", "User-Agent": USER_AGENT,
               "Authorization": "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders="
                                "content-type;host;x-amz-date, Signature=%s"
                                % (access_key, scope, signature)}
    evidence: Dict[str, Any] = {
        "provider": "aws", "service": "Amazon Web Services",
        "operation": "STS GetCallerIdentity (needs no permission, changes nothing)",
        "endpoint": "https://sts.amazonaws.com/", "host": host, "method": "POST",
        "checked_at": now.isoformat(timespec="seconds"),
        "key_sha256": hashlib.sha256(access_key.encode()).hexdigest(), "status": "error"}
    request = Request("https://" + host + "/", data=body.encode(), method="POST",
                      headers=headers)
    opener = opener or build_opener(_NoRedirect)
    try:
        try:
            response = opener.open(request, timeout=TIMEOUT)
        except HTTPError as exc:
            response = exc
        with response:
            code = int(getattr(response, "code", 0) or 0)
            text = _redact(_redact(response.read(MAX_BODY).decode("utf-8", "replace"),
                                   secret_key), access_key)
        evidence["http_status"] = code
        evidence["response_excerpt"] = text[:600]
        if code == 200 and "GetCallerIdentityResult" in text:
            evidence["status"] = "valid"
            account = re.search(r"<Account>(\d+)</Account>", text)
            if account:
                evidence["account"] = {"account": account.group(1)[:4] + "…"}
        elif code == 403 and re.search(r"InvalidClientTokenId|SignatureDoesNotMatch", text):
            evidence["status"] = "invalid"
        elif code == 403:
            evidence["status"] = "restricted"
        else:
            evidence["reason"] = "HTTP %d" % code
    except (OSError, URLError, ValueError) as exc:
        evidence["reason"] = "Network or TLS failure: %s" % type(exc).__name__
    return evidence


# ---------------------------------------------------------------------- danger
def _level(score: float) -> str:
    return next(name for floor, name in LEVELS if score >= floor)


def assess(item: Mapping[str, Any], live: Optional[Mapping[str, Any]] = None,
           is_app: bool = False, value: str = "") -> Dict[str, Any]:
    """The danger of one key of the inventory (0..10), its level, what a working key allows
    and why. `live` is the result of a live check (status valid | restricted | invalid |
    error | not_testable), or None when the key was not tested."""
    hints = [str(item.get(k) or "") for k in ("rule_id", "type", "service", "advice")]
    provider = identify(value or "", hints)
    kind = static_kind(item) if provider is None else ""
    severity = str(item.get("severity") or "medium").lower()
    score = SEVERITY_BASE.get(severity, 5.0)
    reasons: List[Pair] = []
    if provider is not None:
        impact, damage, weight = provider.impact, provider.damage, provider.weight
        no_check = provider.no_check
        category = provider.category
    else:
        impact, damage, weight, no_check = STATIC_KINDS[kind]
        category = kind
    score += {1: -1.0, 2: 0.0, 3: 1.0}.get(weight, 0.0)
    public = bool(item.get("public"))
    if public:
        score = min(score, 2.5)
        reasons.append(("Public by design: meant to ship in apps (check its restrictions).",
                        "عام بطبيعته: مصمم ليُضمَّن في التطبيقات (تحقق من قيوده)."))
    if is_app and not public:
        score += 0.5
        reasons.append(("Inside the app package: anyone who downloads the app can extract it.",
                        "داخل حزمة التطبيق: يستطيع كل من ينزّل التطبيق استخراجه."))
    elif not public:
        reasons.append(("In the source code: it goes into every build and every copy of the "
                        "repository.", "في الكود المصدري: يدخل في كل نسخة من التطبيق والمستودع."))
    places = [loc for loc in item.get("locations") or [] if isinstance(loc, Mapping)]
    if places and all(re.search(r"(^|/)(tests?|spec|__tests__|fixtures?|mocks?)/",
                                str(loc.get("file", ""))) for loc in places):
        score -= 1.5
        reasons.append(("Only in test code.", "في كود الاختبار فقط."))
    claims = item.get("claims") if isinstance(item.get("claims"), Mapping) else {}
    if claims.get("role") == "service_role":
        score = max(score, 9.0)
        reasons.append(("A Supabase service_role token bypasses Row Level Security.",
                        "رمز service_role في Supabase يتجاوز Row Level Security."))
    expiry = claims.get("exp")
    if isinstance(expiry, (int, float)) and expiry < datetime.now(timezone.utc).timestamp():
        score -= 2.0
        reasons.append(("The token has expired (it may still be accepted by a careless server).",
                        "انتهت صلاحية الرمز (قد يقبله خادم مهمل)."))
    if item.get("advice") == "public_fixture":
        score = min(score, 1.0)
        reasons.append(("A known public test key of a library (not a leaked secret).",
                        "مفتاح اختبار عام معروف لمكتبة (ليس سراً مسرّباً)."))
    if item.get("dismissed"):
        score = min(score, 1.0)
        reasons.append(("Dismissed by the reviewer.", "استبعده المراجع."))
    status = str((live or {}).get("status") or "untested")
    if status == "valid":
        score = max(score, 8.0 if weight >= 2 else 6.0) + 1.0
        reasons.insert(0, STATUS_TEXT["valid"])
    elif status == "restricted":
        score = max(score - 0.5, 4.0)
        reasons.insert(0, STATUS_TEXT["restricted"])
    elif status == "invalid":
        score = min(score, 3.0)
        reasons.insert(0, ("The service rejected the key (revoked or expired); remove it anyway "
                           "and check the history for a working one.",
                           "رفضت الخدمة المفتاح (ملغى أو منتهي)؛ احذفه على أي حال وتحقق من السجل "
                           "عن مفتاح يعمل."))
    elif status in ("error", "not_testable"):
        reasons.insert(0, STATUS_TEXT[status])
    score = round(max(0.0, min(10.0, score)), 1)
    return {
        "danger": score, "level": _level(score), "status": status,
        "provider": provider.id if provider else "", "provider_name":
            provider.name if provider else "", "category": category,
        "impact": list(impact), "damage": [list(DAMAGE[d]) for d in damage if d in DAMAGE],
        "damage_kinds": list(damage), "reasons": [list(r) for r in reasons],
        "testable": bool(provider and (provider.check or provider.delegate)),
        "no_check": list(no_check) if (provider is None or not (provider.check or provider.delegate))
        else ["", ""],
        "docs": provider.docs if provider else "",
    }


def key_ref(item: Mapping[str, Any]) -> str:
    """A stable reference of a key of the inventory, the same in a fresh scan (raw values)
    and in the saved one (masked values): its rule, type, service and first place."""
    places = [loc for loc in item.get("locations") or [] if isinstance(loc, Mapping)]
    first = places[0] if places else {}
    text = "|".join(str(x) for x in (item.get("rule_id"), item.get("type"), item.get("service"),
                                     first.get("file"), first.get("line")))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------------- backend resources
# the outcome of a Firebase / backend resource check (sca/firebase_check.py) -> is the data
# reachable without signing in? status valid = exposed, invalid = authentication required.
RESOURCE_OUTCOME: Dict[str, Tuple[str, str, Pair]] = {
    "anonymous_operation_allowed": ("valid", "critical",
        ("Open without authentication: the database or storage answers anyone who knows the "
         "address, with no sign-in.",
         "مفتوح دون مصادقة: تستجيب قاعدة البيانات أو التخزين لأي شخص يعرف العنوان دون تسجيل دخول.")),
    "anonymous_content_read_confirmed": ("valid", "critical",
        ("Public content read without authentication: a stored object was downloaded without "
         "signing in.",
         "قراءة محتوى عام دون مصادقة: نُزّل كائن مخزّن دون تسجيل دخول.")),
    "anonymous_operation_denied": ("invalid", "low",
        ("Authentication required: the service refused the anonymous request (the rules "
         "protect this path).",
         "المصادقة مطلوبة: رفضت الخدمة الطلب المجهول (القواعد تحمي هذا المسار).")),
    "anonymous_content_read_denied": ("invalid", "low",
        ("Authentication required for the object.", "المصادقة مطلوبة للكائن.")),
    "not_found_or_unavailable": ("error", "info",
        ("The resource was not found at this path.", "لم يُعثر على المورد في هذا المسار.")),
    "billing_blocked_inconclusive": ("error", "info",
        ("No conclusion: the provider blocked the request for billing reasons.",
         "لا نتيجة: حجب المزوّد الطلب لأسباب الفوترة.")),
    "inconclusive": ("error", "info", ("No conclusion from this request.",
                                       "لا نتيجة من هذا الطلب.")),
    "see_per_object_results": ("error", "info", ("See each object's result.",
                                                 "انظر نتيجة كل كائن.")),
    "not_tested": ("not_testable", "info", ("Not tested.", "لم يُختبر.")),
}
RESOURCE_KIND: Dict[str, Pair] = {
    "rtdb": ("Firebase Realtime Database", "قاعدة بيانات Firebase الفورية"),
    "storage_list": ("Firebase Storage bucket (listing)", "حاوية تخزين Firebase (السرد)"),
    "storage_metadata": ("Firebase Storage object", "كائن تخزين Firebase"),
    "firestore": ("Cloud Firestore document", "مستند Cloud Firestore"),
    "firestore_collection": ("Cloud Firestore collection", "مجموعة Cloud Firestore"),
}


def resource_ref(evidence: Mapping[str, Any]) -> str:
    text = "firebase|%s|%s" % (evidence.get("operation") or evidence.get("kind"),
                               evidence.get("endpoint") or evidence.get("target"))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def assess_resource(evidence: Mapping[str, Any]) -> Dict[str, Any]:
    """The danger of a Firebase / backend resource from an anonymous read-only check: is its
    data reachable without authentication? (sca/firebase_check.py gives the outcome.)"""
    outcome = str(evidence.get("outcome") or "inconclusive")
    status, level, reason = RESOURCE_OUTCOME.get(outcome, RESOURCE_OUTCOME["inconclusive"])
    kind = str(evidence.get("operation") or evidence.get("kind") or "")
    name = RESOURCE_KIND.get(kind, (kind or "Backend resource", kind or "مورد خلفي"))
    exposed = status == "valid"
    score = 9.5 if exposed else (3.0 if status == "invalid" else 1.0)
    impact = (("Read the project's stored data (records, files) without any account; data can "
               "be harvested at scale.",
               "قراءة بيانات المشروع المخزّنة (سجلات، ملفات) دون أي حساب؛ ويمكن جمعها على نطاق واسع.")
              if exposed else
              ("The service requires authentication for this path.",
               "تتطلب الخدمة المصادقة لهذا المسار."))
    return {
        "danger": round(score, 1), "level": level, "status": status,
        "provider": "firebase", "provider_name": "Firebase",
        "service_name": list(name), "category": "data", "authenticated": not exposed,
        "impact": list(impact),
        "damage": [list(DAMAGE[d]) for d in (("data", "privacy") if exposed else ())],
        "damage_kinds": ["data", "privacy"] if exposed else [],
        "reasons": [list(reason)],
        "testable": True, "no_check": ["", ""],
        "docs": "https://firebase.google.com/docs/rules",
    }
