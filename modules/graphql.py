"""
GraphQLModule — GhostRecon module.
Also carries lightweight gRPC-Web surface-awareness probing — both are
"what's actually behind this modern API surface" checks that recon.py's
generic HTML/JS crawling can't answer on its own.
"""
import json
import re
import time
import urllib.parse

# Apollo/federation directives — their presence in an introspected/SDL
# schema means this isn't a standalone GraphQL API but one subgraph of a
# federated graph, which usually implies internal service-to-service trust
# assumptions (entity resolution, @requires/@provides field composition)
# that are easy to get wrong from a security standpoint.
FEDERATION_DIRECTIVES = ["@key", "@external", "@requires", "@provides", "@extends", "@shareable"]

# gRPC-Web endpoints follow a very distinctive URL shape: /<package>.<Service>/<Method>
GRPC_WEB_PATH_RE = re.compile(r'/([A-Za-z0-9_.]+\.[A-Z][A-Za-z0-9_]*)/([A-Z][A-Za-z0-9_]*)$')

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    requests = None

from modules import BaseModule


class GraphQLModule(BaseModule):
    NAME = "GraphQL Probe"

    def run(self):
        self.ui.section("GraphQL — Introspection & Schema Analysis")
        if not requests:
            return
        try:
            import urllib3; urllib3.disable_warnings()
        except Exception:
            pass

        gql_paths = ["/graphql", "/api/graphql", "/graphiql", "/gql", "/query", "/v1/graphql"]
        s = self._session()
        s.headers.update({"Content-Type": "application/json"})

        found = False
        for path in gql_paths:
            if found:
                break
            url = urllib.parse.urljoin(self.base_url, path)
            try:
                # Check 1: Introspection. NOTE: this previously called
                # Validator.validate_json_schema(), a method that has never
                # existed on core.validator.Validator — every hit raised
                # AttributeError, which the broad except below silently
                # swallowed, so this check has never fired a single finding.
                # Replaced with direct, correct JSON parsing.
                resp = s.post(url, json={"query": "{__schema{types{name}}}"}, timeout=self.timeout)
                if resp.status_code == 200:
                    try:
                        body = resp.json()
                    except ValueError:
                        body = None
                    schema = (body or {}).get("data", {}).get("__schema") if isinstance(body, dict) else None
                    if isinstance(schema, dict) and schema.get("types"):
                        type_names = [t.get("name") for t in schema["types"] if isinstance(t, dict) and t.get("name")]
                        self.db.add(
                            title="GraphQL Introspection Enabled",
                            severity="high", url=url, module=self.NAME,
                            description=(
                                "GraphQL schema introspection is enabled in production, revealing the full "
                                f"API structure: {len(type_names)} type(s) discovered, including "
                                f"{', '.join(type_names[:10])}{'…' if len(type_names) > 10 else ''}."
                            ),
                            remediation="Disable introspection in production. Use query depth limiting and query cost analysis.",
                            cvss="7.5",
                            confidence="CONFIRMED",
                            confidence_score=95,
                            evidence=[f"{len(type_names)} types exposed via introspection"],
                            validation_steps=["status_200", "valid_json", "__schema_types_present"],
                        )
                        self.ui.find("high", "GraphQL Introspection Enabled", url)
                        found = True
                        if url not in self.ctx.setdefault("endpoints", []):
                            self.ctx["endpoints"].append(url)

                # Check 2: Aliased Batching (Query Denial of Service)
                batch_query = "{ " + " ".join([f"q{i}: __typename" for i in range(100)]) + " }"
                resp = s.post(url, json={"query": batch_query}, timeout=self.timeout)
                if resp.status_code == 200:
                    try:
                        body = resp.json()
                    except ValueError:
                        body = None
                    data = (body or {}).get("data") if isinstance(body, dict) else None
                    if isinstance(data, dict) and "q99" in data:
                        self.db.add(
                            title="GraphQL Aliased Query Batching (DoS)",
                            severity="medium", url=url, module=self.NAME,
                            description="GraphQL endpoint allows large aliased queries (100 aliases accepted in one request), which can be abused to bypass rate limits or cause server Denial of Service.",
                            remediation="Implement Query Depth Limiting, Query Cost Analysis, and limit the maximum number of aliases per query.",
                            cvss="5.3",
                            confidence="CONFIRMED",
                            confidence_score=90,
                            validation_steps=["status_200", "valid_json", "all_100_aliases_resolved"],
                        )
                        self.ui.find("medium", "GraphQL Aliased Batching", url)
                        found = True
                        if url not in self.ctx.setdefault("endpoints", []):
                            self.ctx["endpoints"].append(url)

                # Check 3: Array Batching
                array_batch = [{"query": "{__typename}"} for _ in range(10)]
                resp = s.post(url, json=array_batch, timeout=self.timeout)
                if resp.status_code == 200:
                    try:
                        body = resp.json()
                    except ValueError:
                        body = None
                    if (isinstance(body, list) and len(body) >= 2
                            and all(isinstance(item, dict) and "data" in item for item in body)):
                        self.db.add(
                            title="GraphQL Array Batching Enabled",
                            severity="medium", url=url, module=self.NAME,
                            description=f"GraphQL endpoint processed an array of {len(body)} queries in a single request. This allows bypassing standard per-request rate limits for brute force attacks (e.g. against login mutations).",
                            remediation="Disable array-based query batching if not required, or ensure rate limiting applies to the total number of operations, not just HTTP requests.",
                            cvss="5.3",
                            confidence="CONFIRMED",
                            confidence_score=90,
                            validation_steps=["status_200", "valid_json_array", "per_item_data_present"],
                        )
                        self.ui.find("medium", "GraphQL Array Batching", url)
                        found = True
                        if url not in self.ctx.setdefault("endpoints", []):
                            self.ctx["endpoints"].append(url)

                # Check 4: Apollo Federation — a federated subgraph exposes
                # its full internal SDL (including composition directives)
                # via `{ _service { sdl } }`, which most standalone GraphQL
                # servers don't even recognize as a field.
                if self._check_federation(s, url):
                    found = True

                time.sleep(self.delay)
            except Exception:
                continue

        # gRPC-Web awareness — independent of whether a GraphQL endpoint
        # exists at all.
        if self._probe_grpc_web(s):
            found = True

        if not found:
            self.ui.info("No GraphQL endpoint / vulnerabilities found.")

    # ─────────────────────────────────────────────────────────────────────────
    def _check_federation(self, s, url):
        """Apollo/Federation-gateway awareness. `{ _service { sdl } }` is
        the federation-spec introspection query every subgraph implements —
        a hit here reveals the FULL underlying schema (including
        @key/@requires/@provides composition directives) even on a gateway
        that has regular introspection disabled, since gateways often
        forget _service isn't covered by that toggle."""
        try:
            resp = s.post(url, json={"query": "{ _service { sdl } }"}, timeout=self.timeout)
        except Exception:
            return False
        if resp.status_code != 200:
            return False
        try:
            body = resp.json()
        except ValueError:
            return False
        sdl = ((body or {}).get("data") or {}).get("_service", {}).get("sdl") if isinstance(body, dict) else None
        if not sdl or not isinstance(sdl, str):
            return False

        directives_found = sorted({d for d in FEDERATION_DIRECTIVES if d in sdl})
        type_count = len(re.findall(r'\btype\s+\w+', sdl))
        entity_types = re.findall(r'type\s+(\w+)[^{]*@key', sdl)

        self.db.add(
            title="GraphQL Apollo Federation — Subgraph SDL Exposed",
            severity="high" if directives_found else "medium", url=url, module=self.NAME,
            description=(
                f"This endpoint responded to the federation-spec `_service {{ sdl }}` query, "
                f"revealing the full internal subgraph schema ({type_count} type(s)"
                + (f", entity types: {', '.join(entity_types[:10])}" if entity_types else "")
                + f"). This is a SEPARATE code path from standard GraphQL introspection — "
                "it commonly stays enabled even when `__schema` introspection has been "
                "explicitly disabled, since teams forget the federation gateway needs it for "
                "schema composition. Federation directives found: "
                f"{', '.join(directives_found) if directives_found else 'none'}."
            ),
            remediation=(
                "Restrict `_service { sdl }` to internal gateway-to-subgraph traffic only "
                "(network-level isolation or a shared secret header) — never expose it on the "
                "public-facing endpoint, same as you would standard introspection."
            ),
            cvss="6.5" if directives_found else "5.3",
            confidence="CONFIRMED", confidence_score=92,
            validation_steps=["status_200", "valid_json", "_service_sdl_field_present"],
            evidence=[f"SDL length: {len(sdl)} chars", f"Types: {type_count}",
                      f"Federation directives: {', '.join(directives_found) if directives_found else 'none'}"],
        )
        self.ui.find("high" if directives_found else "medium", "GraphQL Federation SDL Exposed", url)
        return True

    def _probe_grpc_web(self, s):
        """
        gRPC-Web surface awareness. Without a .proto definition, we can't
        meaningfully fuzz individual RPCs generically — but we CAN (1) spot
        gRPC-Web endpoints already sitting in ctx['endpoints'] purely from
        their distinctive /<package>.<Service>/<Method> URL shape (recon.py's
        JS mining picks these up as plain paths with no idea what they are),
        and (2) check for the gRPC Server Reflection service, which — like
        GraphQL introspection — lets an attacker enumerate the ENTIRE
        service/method/message surface with zero prior knowledge if left
        enabled in production.
        """
        found = False
        grpc_like = [ep for ep in self.ctx.get("endpoints", []) if GRPC_WEB_PATH_RE.search(ep)]
        if grpc_like:
            self.db.add(
                title="gRPC-Web Endpoint(s) Discovered",
                severity="info", url=grpc_like[0], module=self.NAME,
                description=(
                    f"{len(grpc_like)} URL(s) matching the gRPC-Web path convention "
                    "(/<package>.<Service>/<Method>) were seen during recon. These are worth "
                    "manual review with a gRPC-Web-aware proxy (e.g. grpcurl over a gRPC-Web "
                    "transcoder) — standard HTTP fuzzing tooling generally can't exercise "
                    "Protobuf-encoded request bodies meaningfully without the .proto definitions."
                ),
                remediation="No action required purely for discovery — ensure gRPC-Web methods enforce the same authZ/input-validation as any other API surface.",
                cvss="0.0", confidence="MEDIUM", confidence_score=55,
                validation_steps=["url_shape_matched_grpc_web_convention"],
                evidence=[f"Example: {e}" for e in grpc_like[:5]],
            )
            self.ui.find("info", f"gRPC-Web endpoint(s) discovered ({len(grpc_like)})", grpc_like[0])
            found = True

        reflection_paths = [
            "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
            "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        ]
        for path in reflection_paths:
            url = urllib.parse.urljoin(self.base_url, path)
            try:
                resp = s.post(url, data=b"", timeout=self.timeout,
                               headers={"Content-Type": "application/grpc-web+proto"})
            except Exception:
                continue
            # A real "not found"/routing-miss on a target with no gRPC-Web
            # gateway at all looks like a generic 404 HTML page; a gRPC-Web
            # gateway that routes this path at all (even to reject the
            # empty body) replies with the grpc-status trailer/header
            # gRPC-Web uses instead of a normal HTTP error body.
            if "grpc-status" in {k.lower() for k in resp.headers.keys()}:
                self.db.add(
                    title="gRPC Server Reflection Enabled",
                    severity="high", url=url, module=self.NAME,
                    description=(
                        "The gRPC Server Reflection service responded, which lets any client "
                        "enumerate the complete service/method/message surface (equivalent to "
                        "GraphQL introspection or an exposed OpenAPI spec) with zero prior "
                        "knowledge of the .proto definitions."
                    ),
                    remediation="Disable server reflection in production deployments — it's a development/debugging aid, not a production feature.",
                    cvss="5.3", confidence="HIGH", confidence_score=75,
                    validation_steps=["grpc_status_header_present_on_reflection_path"],
                    evidence=[f"Response headers included grpc-status for: {path}"],
                )
                self.ui.find("high", "gRPC Server Reflection Enabled", url)
                found = True
            time.sleep(self.delay)

        return found


# ─── HTTP Smuggling Module ─────────────────────────────────────────────────────