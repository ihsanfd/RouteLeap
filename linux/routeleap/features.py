# SPDX-License-Identifier: AGPL-3.0-only
"""Coordinate per-user discovery, application selection and explicit site repair."""
import concurrent.futures
import time
from .appwatch import validate_app_rules
from .filters import Filters, protected, public_name
from .discovery import Discovery, valid_scopes
from . import doctor, resolver, autolearn


class Features:
    def __init__(self, engine, options, send):
        if not isinstance(options, dict):
            raise ValueError("Invalid session options.")
        self.engine, self.send, self.net = engine, send, engine.net
        self.filters = Filters(options.get("ads", False), options.get("trackers", False),
                               options.get("custom", ""))
        self.discovery = Discovery(engine, self.filters)
        self.discovery.restore(options.get("cached", []))
        self.dns = None
        self.doh = options.get("doh", False)
        self.recover = options.get("recover", False)
        self.prefer_ipv4 = options.get("prefer_ipv4", False)
        if any(type(flag) is not bool for flag in (self.doh, self.recover, self.prefer_ipv4)):
            raise ValueError("Invalid encrypted DNS setting.")
        self.checks = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.job = None
        self.next_app = 0
        self.configured = False
        self.app_rules = validate_app_rules(options.get("app_rules", []))
        self.startup = options.get("check_tunnel") is True
        self.verified = None
        self.expires = 0
        self.retry_proof = False
        self.monitor = None
        self.network_generation = time.monotonic_ns()

    def link_health(self, retrying):
        """Drop a stale proof and repeat an opted-in startup check once."""
        if retrying:
            self.verified = None
            self.retry_proof = self.startup
            if self.job and self.job[1] is True:
                self.cancel_check()
        elif self.retry_proof and not self.job:
            self.retry_proof = False
            self.request("www.cloudflare.com", True)

    def poll_network(self):
        if self.monitor is None:
            from .monitor import Monitor
            self.monitor = Monitor()
        if not self.monitor.poll():
            return False
        self.network_generation = time.monotonic_ns()
        self.verified = None
        self.cancel_check()
        # Do not carry decisions or pending DNS answers across networks.
        self.engine.invalidate_network()
        if self.dns:
            self.dns.invalidate()
        saved = list(self.discovery.known)
        scopes = list(self.discovery.scopes)
        rules = self.engine.rules
        self.discovery.records.clear()
        self.discovery.restore(saved)
        self.begin(rules, scopes)
        self.configure(rules, scopes, self.discovery.enabled)
        self.retry_proof = False
        if self.startup:
            self.request("www.cloudflare.com", True)
        self.send("info", message="Network changed or resumed. Rechecking routes.")
        return True

    def begin(self, rules, scopes, reset=False):
        # Install resolver policy before launching the first lookup for a new
        # generation. A direct site exception stays on the local resolver.
        from .engine import validate
        validate(rules)
        valid_scopes(scopes, rules)
        resolver.configure(self.doh, rules, scopes, recover=self.recover,
                           prefer_ipv4=self.prefer_ipv4, filters=self.filters,
                           known=() if reset else self.discovery.known)
        self.engine.begin(rules, reset=reset)

    def start(self, options):
        self.configure(self.engine.rules, options.get("scopes", []), options.get("learning", False))
        if self.startup:
            self.request("www.cloudflare.com", True)

    def configure(self, rules, scopes, learning, reset=False):
        valid_scopes(scopes, rules)
        if (learning or scopes or self.doh or self.recover or self.prefer_ipv4
                or (self.discovery.known and not reset)
                or self.filters.exact or self.filters.children or self.filters.builtins):
            if self.dns is None:
                from .dnsproxy import DNSProxy
                proxy = DNSProxy(self.net.uid)
                proxy.filters = self.filters
                proxy.dual_stack = bool(getattr(self.net.profile, "address6", None))
                proxy.start()
                self.dns = proxy
                self.net.guard_dns(proxy.table)
        elif self.dns:
            self.dns.close()
            self.net.guard_dns(None)
            self.dns = None
        if self.dns:
            self.dns.reconfigure(rules, scopes, learning, reset)
        self.cancel_check()
        self.engine.extra = []
        self.discovery.configure(rules, scopes, learning, reset)
        # Already covered manual subdomains survive learning resets.
        self.discovery.last_apply = 0
        self.discovery.tick()
        if self.dns:
            self.dns.watch_saved(*self.discovery.saved_view())

    def forget(self, host):
        resolver.forget(host)
        self.discovery.forget(host)
        if self.dns:
            self.dns.watch_saved(*self.discovery.saved_view())

    def cancel_check(self):
        if self.job:
            host, kind, task = self.job
            self.job = None
            task.cancel()
            if kind is None:
                # A positive doctor result may already have started independent
                # verification. The finished HEAD future cannot cancel that work.
                self.forget(host)

    def request(self, host, tunnel_only=False):
        if self.job:
            self.send("info", message="Wait for the active diagnostic to finish.")
            return
        if (not public_name(host) or protected(host) or resolver.local_name(host) or self.filters.blocked(host) or
                self.discovery.names.get(host) == "direct"):
            self.send("report", host=host if public_name(host) else "", direct="excluded",
                      tunnel="skipped", proof=False, repaired=False)
            return
        self.job = (host, tunnel_only, self.checks.submit(doctor.check, host, self.net, tunnel_only))

    def _report(self):
        host, tunnel_only, job = self.job
        self.job = None
        try:
            report = job.result()
        except (ValueError, OSError):
            report = dict(direct="unknown", tunnel="unknown", proof=False)
        if tunnel_only:
            self.verified = report["tunnel"] == "ok"
            self.expires = time.monotonic() + 180
        elif (report["proof"] and host not in self.discovery.names and
              not any(i["target"] == host and i["result"] == "tunnel" for i in self.engine.items)):
            # A diagnostic result alone is not a route. Resolve again and repeat
            # verified TLS under the normal shared-IP and exclusion policy.
            self.discovery.records.pop(host, None)
            self.discovery.queue(host, (), 60, cached=True)
            self.job = (host, None, job)
            return False
        repaired = bool(not tunnel_only and report["proof"] and
                        any(i["target"] == host and i["result"] == "tunnel" for i in self.engine.items))
        self.send("report", host=host, repaired=repaired, **report)
        return True

    def tick(self):
        changed = False
        now = time.monotonic()
        if self.net.app_started and now >= self.next_app:
            apps = self.net.apps
            old = apps.app_status
            if not self.configured:
                apps.set_rules(self.app_rules)
                self.configured = True
            elif self.app_rules:
                apps.refresh()
            changed = old != apps.app_status
            self.next_app = now + 1
        if self.dns and not self.dns.status()["active"]:
            raise RuntimeError("DNS observer stopped. Returning to the original configuration.")
        changed |= self.discovery.tick(self.dns.drain() if self.dns else ())
        if self.dns:
            self.dns.watch_saved(*self.discovery.saved_view())
        if self.job and self.job[2].done() and not self.engine.pending:
            host, kind, job = self.job
            if kind is None:
                if host in self.discovery.pending or self.discovery.dirty:
                    return changed
                # Second step, after a verified repair decision has been applied.
                self.job = None
                repaired = any(i["target"] == host and i["result"] == "tunnel" for i in self.engine.items)
                self.send("report", host=host, repaired=repaired, **job.result())
                return True
            changed |= self._report()
        return changed

    def status(self):
        return dict(network_generation=self.network_generation,
                    dns=self.dns.status() if self.dns else {}, held=self.discovery.held,
                    app_evidence=(autolearn.evidence(self.engine)
                                  if self.net.app_started and self.discovery.enabled else []),
                    ipv6_profile=bool(getattr(self.net.profile, "address6", None)),
                    ipv6=self.monitor.has_ipv6 if self.monitor else None,
                    learning=self.discovery.enabled, checking=bool(self.job),
                    verified=self.verified if time.monotonic() < self.expires else None,
                    applications=[dict(row, **rule) for row, rule in
                                  zip(self.net.apps.app_status, self.app_rules)]
                    if self.net.app_started else [])

    def close(self):
        resolver.configure(False, [], [])
        self.checks.shutdown(wait=False, cancel_futures=True)
        self.discovery.close()
        if self.dns:
            self.dns.close()
            self.net.guard_dns(None)
