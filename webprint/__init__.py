"""webprint - post-logon behaviour fingerprinting for Azure web logs.

A web adaptation of the PLoB (Post-Logon Behaviour) approach, fed by the Front Door access
and WAF logs, API Management gateway logs and App Service HTTP logs that diagnostic settings
stream to Event Hub: requests -> client / API-key / network sessions -> signal-amplified
fingerprint -> embedding -> nearest-neighbour outlier / cluster hunting -> context-aware analyst.
"""

__version__ = "0.1.0"
