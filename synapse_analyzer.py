#!/usr/bin/env python3
"""
synapse_analyzer.py - offline analyzer for WSO2 / Apache Synapse integration projects.

What it does
  1. Walks a folder and finds Synapse artifacts (APIs, proxies, sequences, endpoints,
     templates, inbound endpoints, tasks, message stores/processors, local entries).
     Works for WSO2 MI VS Code projects (src/main/wso2mi/artifacts), Integration Studio
     projects (src/main/synapse-config) and plain synapse-config folders.
  2. Builds the mediation flow of every entry point (API resource, proxy, inbound
     endpoint, task, message processor) and expands referenced sequences/templates
     into a readable tree.
  3. Finds every class mediator (<class name="...">), locates its Java source in the
     folder (or the .class inside a .jar, using `javap` if a JDK is installed) and
     produces a high-level summary of what the code does.
  4. Writes a technical Markdown report, a human-readable summary (business-level
     steps per flow, with class mediators explained inline) and optionally JSON.

Requirements: Python 3.8+, standard library only. No internet needed.

Usage
  python3 synapse_analyzer.py /path/to/folder
  python3 synapse_analyzer.py /path/to/folder -o report.md --json report.json
  python3 synapse_analyzer.py /path/to/folder --no-expand      # don't inline sequences
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict

SYNAPSE_NS = "http://ws.apache.org/ns/synapse"

TOP_LEVEL_KINDS = {
    "api", "proxy", "sequence", "endpoint", "inboundEndpoint", "template",
    "localEntry", "messageStore", "messageProcessor", "task",
}

SKIP_DIRS = {"node_modules", "target", "build", "bin", "out", ".git", ".idea",
             ".vscode", ".metadata", ".settings", "__pycache__"}

# Mediators we know how to walk into (used for generic recursion)
KNOWN_MEDIATORS = {
    "log", "property", "propertyGroup", "variable", "header", "payloadFactory",
    "enrich", "filter", "switch", "sequence", "call", "send", "respond", "drop",
    "loopback", "call-template", "clone", "iterate", "foreach", "aggregate",
    "class", "script", "xslt", "xquery", "datamapper", "dblookup", "dbreport",
    "store", "throttle", "cache", "validate", "fault", "makefault", "callout",
    "smooks", "enqueue", "rewrite", "jsontransform", "bean", "ejb", "pojoCommand",
    "publishEvent", "entitlementService", "oauthService", "transaction", "ntlm",
    "scatter-gather", "conditionalRouter", "router", "event", "spring", "fastXSLT",
    "builder", "urlrewrite", "dataServiceCall", "in", "out", "jsonTransform",
}


# ----------------------------------------------------------------------------
# small helpers
# ----------------------------------------------------------------------------

def local(tag):
    return tag.split("}", 1)[1] if isinstance(tag, str) and "}" in tag else tag


def ns_of(tag):
    return tag[1:].split("}", 1)[0] if isinstance(tag, str) and tag.startswith("{") else ""


def children(elem):
    return [c for c in elem if isinstance(c.tag, str)]


def child(elem, name):
    for c in children(elem):
        if local(c.tag) == name:
            return c
    return None


def short(text, n=110):
    if text is None:
        return ""
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text if len(text) <= n else text[: n - 1] + "…"


def is_dynamic(key):
    return bool(key) and (key.startswith("{") or key.startswith("$") or "get-property" in key)


def expr_or_value(e):
    """Return a readable value for property/variable/header style elements."""
    if e.get("expression"):
        return f"expr `{short(e.get('expression'), 80)}`"
    if e.get("value") is not None:
        return f"`{short(e.get('value'), 80)}`"
    inner = children(e)
    if inner:
        return f"<inline XML {local(inner[0].tag)}>"
    if e.text and e.text.strip():
        return f"`{short(e.text, 80)}`"
    return "?"


# ----------------------------------------------------------------------------
# discovery
# ----------------------------------------------------------------------------

class Artifact:
    def __init__(self, kind, name, path, elem):
        self.kind, self.name, self.path, self.elem = kind, name, path, elem

    def __repr__(self):
        return f"{self.kind}:{self.name}"


class Index:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.artifacts = []                      # all artifacts
        self.by_kind = defaultdict(dict)         # kind -> name -> Artifact
        self.duplicates = []
        self.java_files = []
        self.jars = []
        self.project_roots = set()
        self.parse_errors = []

    def rel(self, p):
        return os.path.relpath(p, self.root)

    def add(self, art):
        if art.name in self.by_kind[art.kind]:
            self.duplicates.append((art.kind, art.name, self.rel(art.path),
                                    self.rel(self.by_kind[art.kind][art.name].path)))
            return
        self.by_kind[art.kind][art.name] = art
        self.artifacts.append(art)

    def get(self, kind, name):
        return self.by_kind.get(kind, {}).get(name)


def find_project_root(path, stop):
    """Nearest parent folder that looks like an integration project."""
    d = os.path.dirname(path)
    while d.startswith(stop):
        if os.path.isfile(os.path.join(d, "pom.xml")) or os.path.isfile(os.path.join(d, "artifact.xml")):
            # skip the inner artifact.xml folders of Integration Studio, keep the one with pom.xml
            if os.path.isfile(os.path.join(d, "pom.xml")):
                return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.path.dirname(path)


def scan(root, include_target=False):
    idx = Index(root)
    skip = set(SKIP_DIRS)
    if include_target:
        skip.discard("target")
    for dirpath, dirnames, filenames in os.walk(idx.root):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")]
        for f in filenames:
            p = os.path.join(dirpath, f)
            low = f.lower()
            if low.endswith(".java"):
                idx.java_files.append(p)
            elif low.endswith(".jar"):
                idx.jars.append(p)
            elif low.endswith(".xml") and low not in ("pom.xml", "artifact.xml", ".project", ".classpath"):
                load_xml(idx, p)
    return idx


def load_xml(idx, path):
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        # only report parse errors for files that look like synapse files
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                if SYNAPSE_NS in fh.read(4000):
                    idx.parse_errors.append((idx.rel(path), str(e)))
        except OSError:
            pass
        return
    root = tree.getroot()
    tag, ns = local(root.tag), ns_of(root.tag)
    if ns not in (SYNAPSE_NS, ""):
        return
    if tag == "definitions":            # old style synapse.xml with many artifacts
        elems = children(root)
    elif tag in TOP_LEVEL_KINDS:
        elems = [root]
    else:
        return
    project = find_project_root(path, idx.root)
    found = False
    for e in elems:
        kind = local(e.tag)
        if kind not in TOP_LEVEL_KINDS:
            continue
        name = e.get("name") or e.get("key") or os.path.splitext(os.path.basename(path))[0]
        art = Artifact(kind, name, path, e)
        art.project = project
        idx.add(art)
        found = True
    if found:
        idx.project_roots.add(project)


# ----------------------------------------------------------------------------
# endpoint description
# ----------------------------------------------------------------------------

def describe_endpoint_elem(ep, idx, depth=0):
    """Return a one-line description of an <endpoint> element (inline or referenced)."""
    if ep is None:
        return "(no endpoint)"
    key = ep.get("key") or ep.get("key-expression")
    if key:
        if is_dynamic(key) or ep.get("key-expression"):
            return f"dynamic endpoint `{key}`"
        art = idx.get("endpoint", key)
        if art is None:
            return f"endpoint **{key}** (⚠ not found in project)"
        if depth > 3:
            return f"endpoint **{key}**"
        return f"endpoint **{key}** → {describe_endpoint_elem(art.elem, idx, depth + 1)}"
    if ep.get("template"):
        return f"endpoint template **{ep.get('template')}** (uri: {ep.get('uri', '?')})"
    for c in children(ep):
        t = local(c.tag)
        if t == "address":
            return f"address `{c.get('uri')}`" + (f" [{c.get('format')}]" if c.get("format") else "")
        if t == "http":
            return f"HTTP {c.get('method', '').upper() or 'ANY'} `{c.get('uri-template')}`"
        if t == "wsdl":
            return f"WSDL `{c.get('uri')}` service={c.get('service')} port={c.get('port')}"
        if t == "default":
            return "default endpoint (uses To header)"
        if t in ("loadbalance", "failover", "recipientlist"):
            members = [describe_endpoint_elem(x, idx, depth + 1) for x in children(c) if local(x.tag) == "endpoint"]
            members += [f"member {m.get('hostName')}:{m.get('httpPort')}" for m in children(c) if local(m.tag) == "member"]
            return f"{t}[" + "; ".join(members) + "]"
    return "inline endpoint"


# ----------------------------------------------------------------------------
# flow rendering
# ----------------------------------------------------------------------------

class FlowRenderer:
    def __init__(self, idx, expand=True, max_depth=14):
        self.idx = idx
        self.expand = expand
        self.max_depth = max_depth
        self.unresolved = set()                 # (kind, name, from)
        self._current = None

    @staticmethod
    def ln(depth, text):
        return "  " * depth + "- " + text

    # -- references --------------------------------------------------------
    def expand_sequence_ref(self, name, depth, stack, kind="sequence"):
        if not name:
            return []
        if is_dynamic(name):
            return [self.ln(depth, "_(dynamic key, resolved at runtime)_")]
        art = self.idx.get(kind, name)
        if art is None:
            self.unresolved.add((kind, name, str(self._current)))
            return [self.ln(depth, f"⚠ {kind} `{name}` not found in project (registry / other project / built-in?)")]
        if (kind, name) in stack:
            return [self.ln(depth, "↺ recursive reference")]
        if not self.expand or depth >= self.max_depth:
            return [self.ln(depth, f"_(see {kind} `{name}`)_")]
        body = art.elem
        if kind == "template":
            body = child(art.elem, "sequence")
            if body is None:
                return [self.ln(depth, "_(endpoint template)_")]
        lines = self.render_body(body, depth, stack + ((kind, name),))
        if kind == "sequence" and art.elem.get("onError"):
            lines.append(self.ln(depth, f"on error → sequence `{art.elem.get('onError')}`"))
        return lines

    def render_body(self, elem, depth, stack):
        out = []
        if elem is None:
            return out
        for c in children(elem):
            out += self.render_mediator(c, depth, stack)
        return out

    def render_named_or_inline(self, label, holder, attr_name, inline_name, depth, stack):
        """For things like <target sequence="x"> or <target><sequence>..</sequence></target>."""
        out = []
        ref = holder.get(attr_name) if holder is not None else None
        inline = child(holder, inline_name) if holder is not None else None
        if ref:
            out.append(self.ln(depth, f"{label} → sequence `{ref}`"))
            out += self.expand_sequence_ref(ref, depth + 1, stack)
        elif inline is not None:
            out.append(self.ln(depth, f"{label} (inline sequence)"))
            out += self.render_body(inline, depth + 1, stack)
        return out

    # -- mediators -------------------------------------------------------
    def render_mediator(self, m, depth, stack):
        t = local(m.tag)
        L = self.ln
        out = []
        desc = m.get("description")
        note = f"  _({short(desc, 60)})_" if desc else ""

        if t == "log":
            props = [f"{p.get('name')}={expr_or_value(p)}" for p in children(m) if local(p.tag) == "property"]
            msg = child(m, "message")
            s = f"**log** [{m.get('level', m.get('category', 'simple'))}]"
            if msg is not None and msg.text:
                s += f" \"{short(msg.text, 80)}\""
            if props:
                s += " " + ", ".join(props)
            out.append(L(depth, s + note))
        elif t in ("property", "variable"):
            name = m.get("name")
            if m.get("action") == "remove":
                out.append(L(depth, f"**{t}** remove `{name}`" + (f" (scope {m.get('scope')})" if m.get("scope") else "") + note))
            else:
                extra = []
                if m.get("scope"):
                    extra.append(f"scope {m.get('scope')}")
                if m.get("type"):
                    extra.append(m.get("type"))
                out.append(L(depth, f"**{t}** `{name}` = {expr_or_value(m)}" + (f" ({', '.join(extra)})" if extra else "") + note))
        elif t == "propertyGroup":
            out.append(L(depth, "**propertyGroup**" + note))
            out += self.render_body(m, depth + 1, stack)
        elif t == "header":
            act = m.get("action", "set")
            out.append(L(depth, f"**header** {act} `{m.get('name')}`" + ("" if act == "remove" else f" = {expr_or_value(m)}")
                         + (f" (scope {m.get('scope')})" if m.get("scope") else "") + note))
        elif t == "payloadFactory":
            fmt = child(m, "format")
            fmt_text = ""
            if fmt is not None:
                fmt_text = fmt.get("key") or (ET.tostring(children(fmt)[0], encoding="unicode") if children(fmt) else (fmt.text or ""))
                fmt_text = re.sub(r'\sxmlns(:\w+)?="[^"]*"', "", fmt_text)
            args = child(m, "args")
            nargs = len(children(args)) if args is not None else 0
            out.append(L(depth, f"**payloadFactory** ({m.get('media-type', 'xml')}{', ' + m.get('template-type') if m.get('template-type') else ''})"
                         f" builds `{short(fmt_text, 90)}`" + (f" with {nargs} args" if nargs else "") + note))
        elif t == "enrich":
            src, tgt = child(m, "source"), child(m, "target")
            def side(e):
                if e is None:
                    return "?"
                typ = e.get("type", "custom")
                detail = e.get("property") or e.get("xpath") or e.get("key") or ""
                return typ + (f"({detail})" if detail else "")
            out.append(L(depth, f"**enrich** {side(src)} → {side(tgt)}" + (f" [{tgt.get('action')}]" if tgt is not None and tgt.get("action") else "") + note))
        elif t == "filter":
            cond = f"`{m.get('xpath')}`" if m.get("xpath") else f"`{m.get('source')}` matches `{m.get('regex')}`"
            out.append(L(depth, f"**filter** if {cond}" + note))
            then, els = child(m, "then"), child(m, "else")
            if then is None and els is None:
                out += self.render_body(m, depth + 1, stack)
            else:
                if then is not None:
                    out.append(L(depth + 1, "then:" + (f" → sequence `{then.get('sequence')}`" if then.get("sequence") else "")))
                    out += self.expand_sequence_ref(then.get("sequence"), depth + 2, stack) if then.get("sequence") else self.render_body(then, depth + 2, stack)
                if els is not None:
                    out.append(L(depth + 1, "else:" + (f" → sequence `{els.get('sequence')}`" if els.get("sequence") else "")))
                    out += self.expand_sequence_ref(els.get("sequence"), depth + 2, stack) if els.get("sequence") else self.render_body(els, depth + 2, stack)
        elif t == "switch":
            out.append(L(depth, f"**switch** on `{m.get('source')}`" + note))
            for c in children(m):
                ct = local(c.tag)
                if ct == "case":
                    out.append(L(depth + 1, f"case `{c.get('regex')}`:"))
                    out += self.render_body(c, depth + 2, stack)
                elif ct == "default":
                    out.append(L(depth + 1, "default:"))
                    out += self.render_body(c, depth + 2, stack)
        elif t == "sequence":
            key = m.get("key")
            if key:
                out.append(L(depth, f"**→ sequence `{key}`**" + note))
                out += self.expand_sequence_ref(key, depth + 1, stack)
            else:
                out.append(L(depth, "**inline sequence**" + note))
                out += self.render_body(m, depth + 1, stack)
        elif t in ("call", "send", "callout"):
            ep = child(m, "endpoint")
            s = f"**{t}**"
            if t == "call" and m.get("blocking") == "true":
                s += " (blocking)"
            if t == "callout":
                s += f" `{m.get('serviceURL') or m.get('endpointKey')}`"
            elif ep is not None:
                s += " " + describe_endpoint_elem(ep, self.idx)
            elif t == "send":
                s += " to implicit/To-header endpoint"
            out.append(L(depth, s + note))
            if m.get("receive"):
                out.append(L(depth + 1, f"response → sequence `{m.get('receive')}`"))
                out += self.expand_sequence_ref(m.get("receive"), depth + 2, stack)
        elif t in ("respond", "drop", "loopback"):
            meaning = {"respond": "send current message back to client",
                       "drop": "stop processing / drop message",
                       "loopback": "move to out-flow"}[t]
            out.append(L(depth, f"**{t}** – {meaning}" + note))
        elif t == "call-template":
            params = [f"{p.get('name')}={short(p.get('value'), 40)}" for p in children(m) if local(p.tag) == "with-param"]
            target = m.get("target")
            out.append(L(depth, f"**call-template** `{target}`" + (f" ({', '.join(params)})" if params else "") + note))
            out += self.expand_sequence_ref(target, depth + 1, stack, kind="template")
        elif t in ("clone", "iterate", "foreach"):
            s = f"**{t}**"
            if m.get("expression"):
                s += f" over `{m.get('expression')}`"
            if t == "iterate":
                s += f" (sequential={m.get('sequential', 'false')}, continueParent={m.get('continueParent', 'false')})"
            elif t == "clone":
                s += f" (continueParent={m.get('continueParent', 'false')})"
            out.append(L(depth, s + note))
            if t == "foreach":
                out += self.render_named_or_inline("each item", m, "sequence", "sequence", depth + 1, stack)
            for i, tgt in enumerate([c for c in children(m) if local(c.tag) == "target"], 1):
                label = f"target {i}"
                ep = child(tgt, "endpoint")
                if tgt.get("endpoint") or ep is not None:
                    out.append(L(depth + 1, f"{label} → " + (f"endpoint `{tgt.get('endpoint')}`" if tgt.get("endpoint") else describe_endpoint_elem(ep, self.idx))))
                out += self.render_named_or_inline(label, tgt, "sequence", "sequence", depth + 1, stack)
        elif t == "aggregate":
            cc = child(m, "completeCondition")
            oc = child(m, "onComplete")
            s = "**aggregate**"
            if cc is not None:
                msgs = child(cc, "messageCount")
                s += f" (timeout={cc.get('timeout', '-')}" + (f", count {msgs.get('min')}..{msgs.get('max')}" if msgs is not None else "") + ")"
            if oc is not None:
                s += f" on `{oc.get('expression')}`"
            out.append(L(depth, s + note))
            if oc is not None:
                if oc.get("sequence"):
                    out.append(L(depth + 1, f"onComplete → sequence `{oc.get('sequence')}`"))
                    out += self.expand_sequence_ref(oc.get("sequence"), depth + 2, stack)
                else:
                    out.append(L(depth + 1, "onComplete:"))
                    out += self.render_body(oc, depth + 2, stack)
        elif t == "class":
            name = m.get("name")
            props = {p.get("name"): (p.get("value") if p.get("value") is not None else f"expr:{p.get('expression')}")
                     for p in children(m) if local(p.tag) == "property"}
            out.append(L(depth, f"**class mediator** `{name}`" + (f" props {props}" if props else "") + " ⇒ see Class Mediators section" + note))
        elif t == "script":
            if m.get("key"):
                out.append(L(depth, f"**script** ({m.get('language')}) `{m.get('key')}` function `{m.get('function', 'mediate')}`" + note))
            else:
                code = (m.text or "").strip()
                out.append(L(depth, f"**script** ({m.get('language')}) inline, {len(code.splitlines())} lines: `{short(code, 80)}`" + note))
        elif t in ("xslt", "fastXSLT", "xquery"):
            out.append(L(depth, f"**{t}** `{m.get('key')}`" + (f" on `{m.get('source')}`" if m.get("source") else "") + note))
        elif t == "datamapper":
            out.append(L(depth, f"**datamapper** `{m.get('config')}` ({m.get('inputType')} → {m.get('outputType')})" + note))
        elif t in ("dblookup", "dbreport"):
            sqls = [short(s.text, 90) for s in m.iter() if local(s.tag) == "sql" and s.text]
            out.append(L(depth, f"**{t}** SQL: " + " | ".join(f"`{q}`" for q in sqls) + note))
        elif t == "store":
            out.append(L(depth, f"**store** into message store `{m.get('messageStore')}`" + note))
            if m.get("sequence"):
                out += self.expand_sequence_ref(m.get("sequence"), depth + 1, stack)
        elif t == "throttle":
            out.append(L(depth, f"**throttle** id `{m.get('id')}`" + note))
            for attr, lbl in (("onAccept", "accepted"), ("onReject", "rejected")):
                if m.get(attr):
                    out.append(L(depth + 1, f"{lbl} → sequence `{m.get(attr)}`"))
                    out += self.expand_sequence_ref(m.get(attr), depth + 2, stack)
                elif child(m, attr) is not None:
                    out.append(L(depth + 1, f"{lbl}:"))
                    out += self.render_body(child(m, attr), depth + 2, stack)
        elif t == "cache":
            if m.get("collector") == "true":
                out.append(L(depth, "**cache** (collector – stores the response in cache)" + note))
                return out
            out.append(L(depth, f"**cache** lookup (timeout {m.get('timeout', '?')}s)" + note))
            hit = child(m, "onCacheHit")
            if m.get("onCacheHit") or hit is not None:
                out += self.render_named_or_inline("on cache hit", m, "onCacheHit", "onCacheHit", depth + 1, stack) if m.get("onCacheHit") \
                    else [L(depth + 1, "on cache hit:")] + self.render_body(hit, depth + 2, stack)
        elif t == "validate":
            schemas = [s.get("key") for s in children(m) if local(s.tag) == "schema"]
            out.append(L(depth, f"**validate** against {schemas}" + note))
            fail = child(m, "on-fail")
            if fail is not None:
                out.append(L(depth + 1, "on fail:"))
                out += self.render_body(fail, depth + 2, stack)
        elif t in ("makefault", "fault"):
            code, reason = child(m, "code"), child(m, "reason")
            out.append(L(depth, f"**{t}** code={code.get('value') if code is not None else '?'} reason="
                         f"{(reason.get('value') or reason.get('expression')) if reason is not None else '?'}" + note))
        elif t == "scatter-gather":
            out.append(L(depth, "**scatter-gather** (parallel)" + note))
            for i, seq in enumerate([c for c in children(m) if local(c.tag) == "sequence"], 1):
                out.append(L(depth + 1, f"branch {i}:"))
                out += self.render_body(seq, depth + 2, stack)
        elif t in ("in", "out"):
            out.append(L(depth, f"**{t}** (legacy {t}-flow block)"))
            out += self.render_body(m, depth + 1, stack)
        elif "." in t:
            # connector operation e.g. <salesforce.query>, <http.post>, <email.send>
            cfg = m.get("configKey")
            params = [local(c.tag) for c in children(m)]
            out.append(L(depth, f"**connector** `{t}`" + (f" (connection `{cfg}`)" if cfg else "") +
                         (f" params: {', '.join(params[:8])}" if params else "") + note))
        else:
            attrs = ", ".join(f"{k}={short(v, 40)}" for k, v in m.attrib.items() if k != "description")
            out.append(L(depth, f"**{t}**" + (f" ({attrs})" if attrs else "") + note))
            # walk into children that are mediators
            if any(local(c.tag) in KNOWN_MEDIATORS for c in children(m)):
                out += self.render_body(m, depth + 1, stack)
        return out

    # -- entry points ----------------------------------------------------
    def render_flow_part(self, label, holder, attr_name, depth, stack):
        """Render inSequence/outSequence/faultSequence either inline or referenced."""
        out = []
        ref = holder.get(attr_name)
        inline = child(holder, attr_name)
        if ref:
            out.append(self.ln(depth, f"**{label}** → sequence `{ref}`"))
            out += self.expand_sequence_ref(ref, depth + 1, stack)
        elif inline is not None and children(inline):
            out.append(self.ln(depth, f"**{label}**"))
            out += self.render_body(inline, depth + 1, stack)
        return out

    def render_artifact(self, art):
        self._current = art
        e = art.elem
        out = []
        stack = ((art.kind, art.name),)
        if art.kind == "api":
            for r in [c for c in children(e) if local(c.tag) == "resource"]:
                path = r.get("uri-template") or r.get("url-mapping") or "/"
                out.append(f"\n#### `{r.get('methods', 'ANY')} {e.get('context', '')}{'' if path == '/' else path}`\n")
                for lbl in ("inSequence", "outSequence", "faultSequence"):
                    out += self.render_flow_part(lbl, r, lbl, 0, stack)
        elif art.kind == "proxy":
            tgt = child(e, "target")
            if tgt is not None:
                out += self.render_flow_part("inSequence", tgt, "inSequence", 0, stack)
                if tgt.get("endpoint"):
                    out.append(self.ln(0, "**target endpoint** " + describe_endpoint_elem(ET.Element("endpoint", key=tgt.get("endpoint")), self.idx)))
                elif child(tgt, "endpoint") is not None:
                    out.append(self.ln(0, "**target endpoint** " + describe_endpoint_elem(child(tgt, "endpoint"), self.idx)))
                out += self.render_flow_part("outSequence", tgt, "outSequence", 0, stack)
                out += self.render_flow_part("faultSequence", tgt, "faultSequence", 0, stack)
        elif art.kind == "sequence":
            out += self.render_body(e, 0, stack)
            if e.get("onError"):
                out.append(self.ln(0, f"on error → sequence `{e.get('onError')}`"))
        elif art.kind == "template":
            seq = child(e, "sequence")
            if seq is not None:
                out += self.render_body(seq, 0, stack)
            else:
                out.append(self.ln(0, "endpoint template: " + describe_endpoint_elem(child(e, "endpoint"), self.idx)))
        elif art.kind == "inboundEndpoint":
            out.append(self.ln(0, f"injects into sequence `{e.get('sequence')}`" + (f", on error → `{e.get('onError')}`" if e.get("onError") else "")))
            out += self.expand_sequence_ref(e.get("sequence"), 1, stack)
        elif art.kind == "task":
            props = {p.get("name"): p.get("value") or short(ET.tostring(children(p)[0], encoding="unicode"), 60) if children(p) else p.get("value")
                     for p in e.iter() if local(p.tag) == "property"}
            seq = props.get("sequenceName")
            if props.get("injectTo") == "sequence" and seq:
                out.append(self.ln(0, f"injects message into sequence `{seq}`"))
                out += self.expand_sequence_ref(seq, 1, stack)
            elif props.get("proxyName"):
                out.append(self.ln(0, f"injects message into proxy `{props.get('proxyName')}`"))
        elif art.kind == "messageProcessor":
            params = {p.get("name"): (p.text or "").strip() for p in children(e) if local(p.tag) == "parameter"}
            out.append(self.ln(0, f"polls store `{e.get('messageStore')}`" + (f" → endpoint `{e.get('targetEndpoint')}`" if e.get("targetEndpoint") else "")))
            for k, lbl in (("message.processor.reply.sequence", "reply"), ("message.processor.fault.sequence", "fault"),
                           ("message.processor.deactivate.sequence", "deactivate"), ("sequence", "sampling → sequence")):
                if params.get(k):
                    out.append(self.ln(0, f"{lbl} → sequence `{params[k]}`"))
                    out += self.expand_sequence_ref(params[k], 1, stack)
        return out


def entry_point_header(art, idx):
    e = art.elem
    rel = idx.rel(art.path)
    if art.kind == "api":
        return f"### API `{art.name}` — context `{e.get('context')}`" + (f" version {e.get('version')}" if e.get("version") else "") + f"\n_File: {rel}_\n"
    if art.kind == "proxy":
        return f"### Proxy `{art.name}` — transports {e.get('transports', 'http,https')}\n_File: {rel}_\n"
    if art.kind == "inboundEndpoint":
        return f"### Inbound endpoint `{art.name}` — protocol {e.get('protocol') or e.get('class')}\n_File: {rel}_\n"
    if art.kind == "task":
        trig = child(e, "trigger")
        t = ""
        if trig is not None:
            t = f"cron `{trig.get('cron')}`" if trig.get("cron") else f"every {trig.get('interval')}s"
        return f"### Scheduled task `{art.name}` — {t}\n_File: {rel}_\n"
    if art.kind == "messageProcessor":
        return f"### Message processor `{art.name}` — {short(e.get('class'), 80)}\n_File: {rel}_\n"
    return f"### {art.kind} `{art.name}`\n_File: {rel}_\n"


# ----------------------------------------------------------------------------
# reference graph (who calls whom)
# ----------------------------------------------------------------------------

SEQ_REF_ATTRS = {"inSequence", "outSequence", "faultSequence", "onError", "sequence", "receive",
                 "onAccept", "onReject", "onCacheHit"}


def build_references(idx):
    """Return dict (kind,name) -> set of 'kind:name' that reference it."""
    refs = defaultdict(set)
    for art in idx.artifacts:
        src = f"{art.kind}:{art.name}"
        for el in art.elem.iter():
            if not isinstance(el.tag, str):
                continue
            t = local(el.tag)
            for a in SEQ_REF_ATTRS:
                v = el.get(a)
                if v and not is_dynamic(v) and not (t == art.kind and el is art.elem and a == "sequence" and art.kind != "inboundEndpoint"):
                    refs[("sequence", v)].add(src)
            if t == "sequence" and el.get("key"):
                refs[("sequence", el.get("key"))].add(src)
            if t == "call-template" and el.get("target"):
                refs[("template", el.get("target"))].add(src)
            if t == "endpoint" and el.get("key"):
                refs[("endpoint", el.get("key"))].add(src)
            if t == "target" and el.get("endpoint"):
                refs[("endpoint", el.get("endpoint"))].add(src)
            if t == "store" and el.get("messageStore"):
                refs[("messageStore", el.get("messageStore"))].add(src)
            if t == "parameter" and el.get("name") in ("message.processor.reply.sequence", "message.processor.fault.sequence"):
                refs[("sequence", (el.text or "").strip())].add(src)
            if t == "property" and el.get("name") == "sequenceName" and art.kind == "task":
                refs[("sequence", el.get("value"))].add(src)
        if art.kind == "messageProcessor":
            if art.elem.get("messageStore"):
                refs[("messageStore", art.elem.get("messageStore"))].add(src)
            if art.elem.get("targetEndpoint"):
                refs[("endpoint", art.elem.get("targetEndpoint"))].add(src)
    return refs


# ----------------------------------------------------------------------------
# Java (class mediator) analysis
# ----------------------------------------------------------------------------

STR_OR_COMMENT = re.compile(r'("(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')|(/\*.*?\*/|//[^\n]*)', re.S)


def strip_comments(src):
    def repl(m):
        if m.group(1):
            return m.group(1)
        return re.sub(r"[^\n]", " ", m.group(2))
    return STR_OR_COMMENT.sub(repl, src)


CLASS_DECL = re.compile(
    r"\b(class|interface|enum)\s+(\w+)\s*(?:<[^{]*?>)?\s*(?:extends\s+([\w.<>, ]+?))?\s*(?:implements\s+([\w.<>,\s]+?))?\s*\{")

METHOD_DECL = re.compile(
    r"(?:^|[;{}]\s*)((?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|protected|private|static|final|synchronized|abstract|native|default)\s+)*"
    r"(?:<[^>]+>\s+)?[\w.<>\[\],? ]+?\s+(\w+)\s*\(([^)]*)\)\s*(?:throws\s+[\w.,\s]+?)?\s*)\{", re.M)

NOT_METHODS = {"if", "for", "while", "switch", "catch", "synchronized", "try", "else", "do", "return", "new", "throw"}


def match_brace(src, open_pos):
    """Given index of '{', return index of matching '}' (strings already preserved, comments stripped)."""
    depth, i, n = 0, open_pos, len(src)
    while i < n:
        ch = src[i]
        if ch == '"' or ch == "'":
            q = ch
            i += 1
            while i < n and src[i] != q:
                i += 2 if src[i] == "\\" else 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def extract_methods(src):
    methods = {}
    for m in METHOD_DECL.finditer(src):
        name = m.group(2)
        if name in NOT_METHODS:
            continue
        start = m.end() - 1
        end = match_brace(src, start)
        body = src[start + 1:end]
        params = m.group(3).strip()
        methods.setdefault(name, []).append({"params": params, "body": body,
                                             "line": src.count("\n", 0, m.start(1)) + 1})
    return methods


class JavaClass:
    def __init__(self, path, src):
        self.path = path
        self.raw = src
        self.src = strip_comments(src)
        pm = re.search(r"^\s*package\s+([\w.]+)\s*;", self.src, re.M)
        self.package = pm.group(1) if pm else ""
        self.imports = re.findall(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", self.src, re.M)
        cm = CLASS_DECL.search(self.src)
        self.name = cm.group(2) if cm else os.path.splitext(os.path.basename(path))[0]
        self.extends = (cm.group(3) or "").strip() if cm else ""
        self.implements = [x.strip() for x in (cm.group(4) or "").split(",") if x.strip()] if cm else []
        self.fqcn = f"{self.package}.{self.name}" if self.package else self.name
        self.methods = extract_methods(self.src)

    def is_mediator_direct(self):
        bases = [self.extends] + self.implements
        return any(re.search(r"\b(AbstractMediator|Mediator|AbstractListMediator)\b", b or "") for b in bases)


def build_java_index(idx):
    classes = {}
    by_simple = defaultdict(list)
    for p in idx.java_files:
        try:
            with open(p, encoding="utf-8", errors="ignore") as fh:
                jc = JavaClass(p, fh.read())
        except OSError:
            continue
        classes[jc.fqcn] = jc
        by_simple[jc.name].append(jc)
    return classes, by_simple


def is_mediator(jc, by_simple, seen=None):
    seen = seen or set()
    if jc.fqcn in seen:
        return False
    seen.add(jc.fqcn)
    if jc.is_mediator_direct():
        return True
    base = re.sub(r"<.*", "", jc.extends or "").split(".")[-1]
    for parent in by_simple.get(base, []):
        if is_mediator(parent, by_simple, seen):
            return True
    return False


# capability detection: (label, regex)
CAPABILITIES = [
    ("Reads message context properties", r"(?<!System)\.getProperty\s*\("),
    ("Sets message context properties", r"\.setProperty\s*\("),
    ("Uses MI variables (getVariable/setVariable)", r"\.(?:get|set)Variable\s*\("),
    ("Reads/modifies HTTP transport headers", r"TRANSPORT_HEADERS"),
    ("Reads the message payload (SOAP/XML)", r"getEnvelope\s*\(|getFirstElement\s*\(|getBody\s*\("),
    ("Reads the JSON payload", r"JsonUtil\.(?:getJsonPayload|jsonPayloadToString|toJsonString)|getJsonPayload"),
    ("Replaces/modifies the payload", r"setEnvelope\s*\(|JsonUtil\.(?:getNewJsonPayload|setJsonPayload)|\.addChild\s*\(|\.detach\s*\(|removeChildren"),
    ("Makes outbound HTTP calls", r"HttpURLConnection|CloseableHttpClient|HttpClients?\b|OkHttpClient|RestTemplate|WebClient|HttpRequest\.newBuilder|new\s+URL\s*\("),
    ("Accesses a database (JDBC)", r"DriverManager|DataSource|PreparedStatement|\.executeQuery\s*\(|\.executeUpdate\s*\(|ResultSet"),
    ("Uses cryptography / signing / encoding", r"\bCipher\b|MessageDigest|Mac\.getInstance|\bSignature\b|KeyStore|SecretKeySpec|Base64|Jwts?\b|JWT"),
    ("Parses/builds JSON with a library", r"\bGson\b|JsonParser|JSONObject|JSONArray|ObjectMapper|JsonObject|JsonNode"),
    ("Works with XML (AXIOM/XPath/DOM)", r"OMElement|OMFactory|AXIOMXPath|SynapseXPath|XPathFactory|DocumentBuilder"),
    ("Reads/writes files", r"FileInputStream|FileOutputStream|FileReader|FileWriter|Files\.|new\s+File\s*\("),
    ("Reads registry / local entries", r"getRegistry\s*\(|getEntry\s*\(|getConfiguration\s*\(\)\s*\.\s*getEntry|getLocalEntry"),
    ("Keeps static/shared state or cache", r"static\s+(?:final\s+)?(?:Concurrent)?(?:Hash)?Map|static\s+(?:final\s+)?\w*Cache|Caffeine|Guava.*Cache"),
    ("Starts threads / async work", r"ExecutorService|Executors\.|new\s+Thread\s*\(|CompletableFuture"),
    ("Talks to messaging systems", r"\bjavax\.jms|\bjakarta\.jms|KafkaProducer|KafkaConsumer|rabbitmq|MessageProducer"),
    ("Reads system properties / env vars", r"System\.getProperty|System\.getenv"),
    ("Uses SecureVault / secrets", r"SecretResolver|SecureVault|wso2:vault-lookup|resolveSecret"),
    ("Injects/calls sequences programmatically", r"getSequence\s*\(|\.mediate\s*\(\s*\w+\s*\)|injectMessage"),
    ("Raises Synapse errors (fault sequence)", r"handleException\s*\(|SynapseException"),
    ("Sets error properties (ERROR_CODE/ERROR_MESSAGE)", r"\"ERROR_(?:CODE|MESSAGE|DETAIL)\""),
    ("Uses date/time", r"LocalDate|LocalDateTime|Instant\b|SimpleDateFormat|DateTimeFormatter|new\s+Date\s*\("),
    ("Uses regex", r"Pattern\.compile|\.matches\s*\(|\.replaceAll\s*\("),
]

OUTLINE_LINE = re.compile(
    r"^\s*(?:\}?\s*(?:else\s+)?if\b|\}?\s*else\b|for\b|while\b|switch\b|case\b|default\s*:|try\b|\}?\s*catch\b|\}?\s*finally\b|return\b|throw\b|"
    r".*\b(?:setProperty|getProperty|setVariable|getVariable|setEnvelope|setJsonPayload|getNewJsonPayload|handleException|executeQuery|executeUpdate|execute|openConnection|log\.\w+)\s*\()")


def outline(body, own_methods=(), max_lines=45):
    lines = []
    base = None
    own_rx = re.compile(r"(?<![\w.])(?:" + "|".join(map(re.escape, own_methods)) + r")\s*\(") if own_methods else None
    for raw in body.splitlines():
        if not raw.strip() or raw.strip() in ("{", "}"):
            continue
        if OUTLINE_LINE.match(raw) or (own_rx and own_rx.search(raw)):
            indent = len(raw) - len(raw.lstrip())
            base = indent if base is None else min(base, indent)
            lines.append((indent, short(raw.strip(), 120)))
    if not lines:
        return []
    res = [" " * max(0, (i - base)) + s for i, s in lines]
    if len(res) > max_lines:
        res = res[:max_lines] + [f"... ({len(res) - max_lines} more lines)"]
    return res


NON_MESSAGE_CALLS = {
    "getProperty", "setProperty", "getVariable", "setVariable", "get", "has", "put", "remove", "equals",
    "equalsIgnoreCase", "startsWith", "endsWith", "contains", "split", "matches", "getAsJsonObject",
    "getAsJsonArray", "getInstance", "compile", "addProperty", "getString", "getInt", "getLong", "getBigDecimal",
    "prepareStatement", "replace", "replaceAll", "format", "info", "debug", "warn", "error", "trace", "fatal",
    "getOrDefault", "containsKey", "indexOf", "append", "valueOf", "parseString", "lookup", "getHeader",
    "setHeader", "getParameter", "getEntry", "getSequence", "getEndpoint", "forName", "getenv",
}


def business_messages(text):
    """String literals passed to non-trivial calls (reject(..), errors.add(..), throw new X(..), handleException(..))
    - these are usually the business rules / failure reasons written by the developer."""
    msgs = []
    for fn, lit, plus in re.findall(r'(\w+)\s*\((?:[^();"]|\([^()"]*\))*?"((?:\\.|[^"\\])*)"\s*(\+)?', text):
        if fn in NON_MESSAGE_CALLS:
            continue
        s = lit.strip()
        if " " not in s or not re.search(r"[A-Za-z]{3}", s) or re.match(r"(?i)(select|insert|update|delete|merge|call|https?:)\b", s):
            continue
        s = s.rstrip(" :")
        if plus:
            s += " …"
        if s not in msgs:
            msgs.append(s)
    return msgs[:15]


def literal_names(pattern, text):
    return sorted(set(re.findall(pattern, text)))


def call_chain(jc, start="mediate", max_depth=4):
    """Which methods of the same class are called (transitively) from mediate()."""
    own = set(jc.methods)
    chain, seen = [], {start}

    def visit(name, depth):
        if depth > max_depth:
            return
        for m in jc.methods.get(name, []):
            for called in re.findall(r"(?<![\w.])(\w+)\s*\(", m["body"]) + re.findall(r"this\.(\w+)\s*\(", m["body"]):
                if called in own and called not in seen:
                    seen.add(called)
                    chain.append(("  " * depth) + called + "()")
                    visit(called, depth + 1)
    visit(start, 0)
    return chain


def analyze_java(jc, java_by_simple, usage_props):
    """Produce a dict with a high-level summary of a class mediator."""
    res = {"fqcn": jc.fqcn, "file": jc.path, "extends": jc.extends, "implements": jc.implements}

    # configurable properties = setters (Synapse calls setX for <property name="x">)
    setters = sorted({m[3].lower() + m[4:] for m in jc.methods if m.startswith("set") and len(m) > 3 and m not in ("setProperty",)})
    res["config_properties"] = setters
    xml_props = set(usage_props)
    res["xml_props_without_setter"] = sorted(p for p in xml_props if p and p not in setters)
    res["setters_not_set_in_xml"] = sorted(p for p in setters if xml_props and p not in xml_props)

    mediate = jc.methods.get("mediate", [])
    body = "\n".join(m["body"] for m in mediate)
    chain = call_chain(jc)
    # bodies of mediate + transitively called private methods
    called_names = {c.strip().rstrip("()") for c in chain}
    flow_text = body + "\n" + "\n".join(m["body"] for n in called_names for m in jc.methods.get(n, []))
    whole = jc.src

    res["has_mediate"] = bool(mediate)
    res["call_chain"] = chain
    res["reads_properties"] = literal_names(r"(?<!System\.)getProperty\s*\(\s*\"([^\"]+)\"", flow_text or whole)
    res["writes_properties"] = literal_names(r"setProperty\s*\(\s*\"([^\"]+)\"", flow_text or whole)
    res["reads_variables"] = literal_names(r"getVariable\s*\(\s*\"([^\"]+)\"", flow_text or whole)
    res["writes_variables"] = literal_names(r"setVariable\s*\(\s*\"([^\"]+)\"", flow_text or whole)
    res["headers"] = literal_names(r"[hH]eader\w*\s*\.\s*(?:get|put|remove|containsKey)\s*\(\s*\"([A-Za-z][\w-]*)\"", whole) \
        if "TRANSPORT_HEADERS" in whole else []
    res["capabilities"] = [label for label, rx in CAPABILITIES if re.search(rx, whole)]
    res["log_messages"] = [short(x, 100) for x in re.findall(r"\blog\.(?:info|warn|error|debug)\s*\(\s*\"([^\"]+)\"", whole)][:10]
    res["urls"] = sorted(set(re.findall(r"\"((?:https?|jdbc|ftp|amqp)[^\"]+)\"", whole)))[:10]
    res["sql"] = [short(x, 120) for x in re.findall(r"\"\s*((?:SELECT|INSERT|UPDATE|DELETE|MERGE|CALL)\b[^\"]*)\"", whole, re.I)][:10]
    res["returns_false"] = bool(re.search(r"return\s+false\s*;", body))
    res["throws"] = literal_names(r"throw\s+new\s+(\w+)", whole)
    res["messages"] = business_messages(flow_text)
    res["stop_conditions"] = [short(c, 110) for c in re.findall(r"if\s*\((.+?)\)\s*\{?\s*return\s+false\s*;", body, re.S)]
    res["outline"] = outline(body, [n for n in jc.methods if n != "mediate" and not n.startswith(("set", "get")) and n != jc.name])

    # helper classes from the same codebase used by this mediator
    helpers = []
    for simple, jcs in java_by_simple.items():
        if simple == jc.name:
            continue
        if re.search(rf"\b{re.escape(simple)}\b", jc.src):
            for h in jcs:
                if h.package == jc.package or h.fqcn in jc.imports or any(i.endswith(".*") and h.package == i[:-2] for i in jc.imports):
                    caps = [label for label, rx in CAPABILITIES if re.search(rx, h.src)]
                    helpers.append({"fqcn": h.fqcn, "file": h.path, "capabilities": caps,
                                    "urls": sorted(set(re.findall(r"\"((?:https?|jdbc|ftp|amqp)[^\"]+)\"", h.src))),
                                    "public_methods": sorted(n for n in h.methods if n != h.name)[:15]})
    res["helpers"] = helpers
    res["summary"] = summarize(res)
    return res


def summarize(r):
    """Turn the extracted facts into readable sentences."""
    s = []
    base = r.get("extends") or ", ".join(r.get("implements", []))
    s.append(f"`{r['fqcn'].split('.')[-1]}` is a class mediator ({base or 'Mediator'}).")
    if r.get("config_properties"):
        s.append("It is configured from the XML through: " + ", ".join(f"`{p}`" for p in r["config_properties"]) + ".")
    if r.get("reads_properties"):
        s.append("It reads message properties " + ", ".join(f"`{p}`" for p in r["reads_properties"]) + ".")
    if r.get("reads_variables"):
        s.append("It reads variables " + ", ".join(f"`{p}`" for p in r["reads_variables"]) + ".")
    caps = r.get("capabilities", [])
    interesting = [c for c in caps if not c.startswith(("Reads message context", "Sets message context", "Uses date", "Uses regex"))]
    if interesting:
        s.append("Main activities: " + "; ".join(c[0].lower() + c[1:] for c in interesting) + ".")
    if r.get("call_chain"):
        s.append("`mediate()` delegates to: " + ", ".join(c.strip() for c in r["call_chain"][:8]) + ".")
    if r.get("writes_properties"):
        s.append("It sets properties " + ", ".join(f"`{p}`" for p in r["writes_properties"]) + " for later mediators.")
    if r.get("writes_variables"):
        s.append("It sets variables " + ", ".join(f"`{p}`" for p in r["writes_variables"]) + ".")
    if r.get("returns_false"):
        s.append("On some path it returns `false`, which **stops the mediation flow** at this point.")
    if "Raises Synapse errors (fault sequence)" in caps:
        s.append("On errors it raises a SynapseException, so control goes to the **fault sequence**.")
    for h in r.get("helpers", []):
        hcaps = [c for c in h["capabilities"] if c not in caps]
        s.append(f"It uses helper `{h['fqcn'].split('.')[-1]}`" +
                 (" which " + "; ".join(c[0].lower() + c[1:] for c in hcaps) + "." if hcaps else "."))
    if not r.get("has_mediate"):
        s.append("⚠ No `mediate()` method found in this file (it may be inherited from a parent class).")
    return " ".join(s)


def analyze_from_jar(fqcn, jars):
    """Fallback when there is no source: look inside jars, use javap if available."""
    entry = fqcn.replace(".", "/") + ".class"
    for jar in jars:
        try:
            with zipfile.ZipFile(jar) as z:
                if entry not in z.namelist():
                    continue
        except (zipfile.BadZipFile, OSError):
            continue
        res = {"fqcn": fqcn, "file": jar, "from_jar": True}
        javap = shutil.which("javap")
        if not javap:
            res["summary"] = (f"Found compiled class in `{os.path.basename(jar)}` but no source and no `javap` (JDK) "
                              "on this machine, so the logic could not be inspected.")
            return res
        try:
            outp = subprocess.run([javap, "-cp", jar, "-p", "-c", "-constants", fqcn],
                                  capture_output=True, text=True, timeout=60).stdout
        except (subprocess.SubprocessError, OSError) as e:
            res["summary"] = f"javap failed: {e}"
            return res
        strings = sorted(set(re.findall(r"// String (.+)", outp)))
        invoked = sorted(set(re.findall(r"// (?:Interface)?Method ([\w/$]+\.\w+)", outp)))
        methods = re.findall(r"^\s+(?:public|private|protected)[^(]*\s(\w+)\(", outp, re.M)
        mm = re.search(r"boolean mediate\(.*?\n\s*Code:\n(.*?)(?:\n\s*\n|\n\s+(?:public|private|protected) )", outp, re.S)
        res["returns_false"] = bool(mm and re.search(r"iconst_0\s*\n\s*\d+: ireturn", mm.group(1)))
        text = outp.replace("/", ".")
        caps = [label for label, rx in CAPABILITIES if re.search(rx, text)]
        res.update({"methods": sorted(set(methods)), "string_constants": strings[:40],
                    "invoked": [i.replace("/", ".") for i in invoked if not i.startswith("java/lang/StringBuilder")][:60],
                    "capabilities": caps})
        res["summary"] = (f"Analysed bytecode from `{os.path.basename(jar)}` (no source). Methods: {', '.join(sorted(set(methods)))}. "
                          + ("Main activities: " + "; ".join(c.lower() for c in caps) + ". " if caps else "")
                          + ("`mediate()` can return `false`, which **stops the mediation flow**." if res["returns_false"] else ""))
        return res
    return None


# ----------------------------------------------------------------------------
# report
# ----------------------------------------------------------------------------

ENTRY_KINDS = ["api", "proxy", "inboundEndpoint", "task", "messageProcessor"]


def build_report(idx, expand=True):
    renderer = FlowRenderer(idx, expand=expand)
    refs = build_references(idx)
    md = []
    data = {"root": idx.root, "artifacts": [], "class_mediators": [], "warnings": []}

    counts = {k: len(v) for k, v in idx.by_kind.items()}
    md.append("# Synapse Integration Project Analysis\n")
    md.append(f"Scanned folder: `{idx.root}`\n")
    md.append("## 1. Summary\n")
    if idx.project_roots:
        md.append("Projects found:\n")
        for p in sorted(idx.project_roots):
            md.append(f"- `{idx.rel(p) or '.'}`")
        md.append("")
    md.append("| Artifact type | Count |\n|---|---|")
    for k in sorted(counts):
        md.append(f"| {k} | {counts[k]} |")
    md.append(f"| Java source files | {len(idx.java_files)} |")
    md.append(f"| JAR files | {len(idx.jars)} |\n")

    # 2. entry points
    md.append("## 2. Entry points and their flows\n")
    md.append("Each flow is shown in execution order. Referenced sequences/templates are expanded inline.\n")
    for kind in ENTRY_KINDS:
        for name in sorted(idx.by_kind.get(kind, {})):
            art = idx.by_kind[kind][name]
            md.append(entry_point_header(art, idx))
            md += renderer.render_artifact(art) or ["- _(empty)_"]
            md.append("")
            data["artifacts"].append({"kind": kind, "name": name, "file": idx.rel(art.path)})

    # 3. sequences
    md.append("## 3. Sequences\n")
    for name in sorted(idx.by_kind.get("sequence", {})):
        art = idx.by_kind["sequence"][name]
        used_by = sorted(refs.get(("sequence", name), set()) - {f"sequence:{name}"})
        md.append(f"### Sequence `{name}`\n_File: {idx.rel(art.path)}_  \n"
                  f"Used by: {', '.join(f'`{u}`' for u in used_by) if used_by else '**nobody (unused or main/fault default)**'}\n")
        md += renderer.render_artifact(art) or ["- _(empty)_"]
        md.append("")
        data["artifacts"].append({"kind": "sequence", "name": name, "file": idx.rel(art.path), "used_by": used_by})

    # 4. templates
    if idx.by_kind.get("template"):
        md.append("## 4. Templates\n")
        for name in sorted(idx.by_kind["template"]):
            art = idx.by_kind["template"][name]
            params = [p.get("name") for p in children(art.elem) if local(p.tag) == "parameter"]
            used_by = sorted(refs.get(("template", name), set()))
            md.append(f"### Template `{name}` ({', '.join(params) or 'no params'})\n_File: {idx.rel(art.path)}_  \n"
                      f"Used by: {', '.join(f'`{u}`' for u in used_by) or 'nobody'}\n")
            md += renderer.render_artifact(art)
            md.append("")

    # 5. endpoints & stores
    md.append("## 5. Endpoints\n")
    md.append("| Name | Target | Used by |\n|---|---|---|")
    for name in sorted(idx.by_kind.get("endpoint", {})):
        art = idx.by_kind["endpoint"][name]
        target = describe_endpoint_elem(art.elem, idx).replace("|", "\\|")
        md.append(f"| `{name}` | {target} | {', '.join(sorted(refs.get(('endpoint', name), set()))) or '—'} |")
    md.append("")
    for kind, title in (("messageStore", "Message stores"), ("localEntry", "Local entries")):
        if idx.by_kind.get(kind):
            md.append(f"**{title}:** " + ", ".join(f"`{n}`" for n in sorted(idx.by_kind[kind])) + "\n")

    # 6. class mediators
    md.append("## 6. Class mediators\n")
    java_classes, java_by_simple = build_java_index(idx)
    # direct usages: the artifact whose own XML contains the <class> element
    used = defaultdict(list)
    for art in idx.artifacts:
        for el in art.elem.iter():
            if isinstance(el.tag, str) and local(el.tag) == "class" and el.get("name"):
                props = {p.get("name"): (p.get("value") if p.get("value") is not None else f"expr:{p.get('expression')}")
                         for p in children(el) if local(p.tag) == "property"}
                used[el.get("name")].append((f"{art.kind}:{art.name}", props))
    # include mediator classes in source that are never referenced from XML
    for fq, jc in java_classes.items():
        if fq not in used and is_mediator(jc, java_by_simple):
            used[fq] = []
    if not used:
        md.append("_No class mediators found._\n")
    for fqcn in sorted(used):
        usages = used[fqcn]
        md.append(f"### `{fqcn}`\n")
        all_props = {}
        if usages:
            md.append("Used in:")
            for where, p in usages:
                all_props.update(p)
                md.append(f"- `{where}`" + (" with " + ", ".join(f"`{k}`=`{short(v, 50)}`" for k, v in p.items()) if p else " (no properties)"))
            md.append("")
        else:
            md.append("⚠ **Not referenced from any Synapse XML** in this folder (dead code, or used by another project).\n")
            all_props = {}
        jc = java_classes.get(fqcn)
        if jc is None:
            # maybe package differs; try simple name match
            cand = java_by_simple.get(fqcn.split(".")[-1], [])
            if len(cand) == 1:
                jc = cand[0]
                md.append(f"_(source matched by class name only: {jc.fqcn})_\n")
        if jc is not None:
            r = analyze_java(jc, java_by_simple, all_props.keys())
            r["file"] = idx.rel(r["file"])
            md.append(f"_Source: {r['file']}_\n")
            md.append(f"**What it does (high level):** {r['summary']}\n")
            facts = [("Configurable properties (setters)", r["config_properties"]),
                     ("Reads properties", r["reads_properties"]), ("Writes properties", r["writes_properties"]),
                     ("Reads variables", r["reads_variables"]), ("Writes variables", r["writes_variables"]),
                     ("HTTP headers touched", r["headers"]), ("Capabilities", r["capabilities"]),
                     ("Exceptions thrown", r["throws"]), ("URLs in code", r["urls"]), ("SQL in code", r["sql"]),
                     ("Log messages", r["log_messages"])]
            for label, vals in facts:
                if vals:
                    md.append(f"- **{label}:** " + ", ".join(f"`{v}`" for v in vals))
            if r["xml_props_without_setter"]:
                md.append(f"- ⚠ **XML sets properties with no setter in the class:** {r['xml_props_without_setter']}")
            if r["call_chain"]:
                md.append("\n**Call chain from `mediate()`:**\n```\nmediate()\n" + "\n".join("  " + c for c in r["call_chain"]) + "\n```")
            if r["outline"]:
                md.append("\n**`mediate()` logic outline** (control flow and key calls only):\n```java\n" + "\n".join(r["outline"]) + "\n```")
            for h in r["helpers"]:
                md.append(f"- Helper `{h['fqcn']}` ({idx.rel(h['file'])}): " + (", ".join(h["capabilities"]) or "utility code")
                          + (f"; methods: {', '.join(h['public_methods'])}" if h["public_methods"] else ""))
                h["file"] = idx.rel(h["file"])
            md.append("")
            data["class_mediators"].append(r)
        else:
            jr = analyze_from_jar(fqcn, idx.jars)
            if jr:
                jr["file"] = idx.rel(jr["file"])
                md.append(f"**What it does (high level):** {jr['summary']}\n")
                if jr.get("string_constants"):
                    md.append("- **String constants:** " + ", ".join(f"`{short(s, 60)}`" for s in jr["string_constants"]))
                if jr.get("invoked"):
                    md.append("- **Calls:** " + ", ".join(f"`{s}`" for s in jr["invoked"][:30]))
                md.append("")
                data["class_mediators"].append(jr)
            else:
                msg = f"Source for `{fqcn}` not found in this folder (built-in mediator or external dependency)."
                md.append(f"⚠ {msg}\n")
                data["warnings"].append(msg)

    # 7. warnings
    md.append("## 7. Warnings / things to check\n")
    warns = []
    unresolved = defaultdict(set)
    for kind, name, frm in renderer.unresolved:
        unresolved[(kind, name)].add(frm)
    for (kind, name), frms in sorted(unresolved.items()):
        warns.append(f"Unresolved {kind} `{name}` (reached from {', '.join(f'`{f}`' for f in sorted(frms))})")
    for kind, name, a, b in idx.duplicates:
        warns.append(f"Duplicate {kind} `{name}` in `{a}` and `{b}` (first one used)")
    for f, e in idx.parse_errors:
        warns.append(f"XML parse error in `{f}`: {e}")
    for name in sorted(idx.by_kind.get("endpoint", {})):
        if not refs.get(("endpoint", name)):
            warns.append(f"Endpoint `{name}` is never referenced")
    warns += data["warnings"]
    md += [f"- {w}" for w in warns] or ["- None"]
    data["warnings"] = warns
    return "\n".join(md) + "\n", data


# ----------------------------------------------------------------------------
# Human-readable summary (rule based - no LLM)
#   Turns the mediation tree into numbered business steps, hides technical noise,
#   merges "build payload + call" into one step, explains conditions and inlines
#   what each class mediator does (purpose, checks, outputs).
# ----------------------------------------------------------------------------

_SUFFIX_RX = re.compile(r"(?:InboundEndpoint|Sequence|Seq|Endpoint|EP|Ep|Template|Tmpl|Proxy|API|Api|Mediator|Inbound|Task)$")
TECHNICAL_PROPS = {"messageType", "ContentType", "FORCE_SC_ACCEPTED", "OUT_ONLY", "NO_ENTITY_BODY", "REST_URL_POSTFIX",
                   "FORCE_ERROR_ON_SOAP_FAULT", "DISABLE_CHUNKING", "PRESERVE_WS_ADDRESSING", "TRANSPORT_HEADERS",
                   "FORCE_HTTP_1.0", "POST_TO_URI", "HTTP_METHOD", "RESPONSE", "ClientApiNonBlocking", "preserveProcessedHeaders"}


def humanize(name):
    """OrderValidationMediator -> 'Order validation', CommonFaultSeq -> 'Common fault'."""
    if not name:
        return "?"
    base = name.split(".")[-1]
    stripped = _SUFFIX_RX.sub("", base) or base
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", stripped)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    words = re.sub(r"[_\-.]+", " ", s).split()
    out = [w if (w.isupper() and len(w) > 1) else w.lower() for w in words]
    if out:
        out[0] = out[0][0].upper() + out[0][1:]
    return " ".join(out) or base


def human_expr(x):
    if not x:
        return "?"
    x = x.strip()
    m = re.fullmatch(r"json-eval\(\$\.?(.*)\)", x)
    if m:
        return f"request field `{m.group(1)}`" if m.group(1) else "the whole JSON payload"
    y = re.sub(r"get-property\(\s*'(?:[^']*'\s*,\s*')?([^']+)'\s*\)", r"\1", x)
    y = re.sub(r"\$ctx:([\w.]+)", r"\1", y)
    y = y.replace("$axis2:HTTP_SC", "HTTP status")
    y = re.sub(r"\$axis2:([\w.]+)", r"\1", y)
    y = re.sub(r"\$trp:([\w-]+)", r"header \1", y)
    y = re.sub(r"\$url:([\w-]+)", r"query param \1", y)
    y = re.sub(r"\$func:(\w+)", r"param \1", y)
    y = re.sub(r"json-eval\(\$\.?([^)]*)\)", r"payload.\1", y)
    return f"`{y}`"


def ctx_names(expr):
    if not expr:
        return []
    return re.findall(r"\$ctx:([\w.]+)", expr) + re.findall(r"get-property\(\s*'(?:[^']*'\s*,\s*')?([^']+)'\s*\)", expr)


def human_regex(rx):
    if re.fullmatch(r"\d\\d\\d", rx):
        return f"is {rx[0]}xx"
    if rx in ("true", "false"):
        return f"is {rx}"
    if re.fullmatch(r"[\w.-]+(\|[\w.-]+)+", rx):
        return "is " + " or ".join(f"`{v}`" for v in rx.split("|"))
    if re.fullmatch(r"[\w.-]+", rx):
        return f"is `{rx}`"
    return f"matches `{rx}`"


def url_host(u):
    m = re.match(r"^\w+://([^/]+)", u or "")
    return m.group(1) if m else (u or "")


def cron_text(c):
    p = (c or "").split()
    if len(p) >= 6 and p[3:6] in (["*", "*", "?"], ["?", "*", "*"]) and p[1].isdigit() and p[2].isdigit():
        return f"daily at {int(p[2]):02d}:{int(p[1]):02d}"
    return f"cron `{c}`"


def S(text, kids=None, head=None):
    return {"t": text, "c": kids or [], "h": head}


def plain(text):
    """Strip markdown bold/italic markers but keep identifiers like AUTH_STATUS intact."""
    t = text.replace("**", "")
    return re.sub(r"(?<![\w`])_|_(?![\w`])", "", t)


def headline(step):
    if step.get("h"):
        return step["h"]
    t = plain(step["t"]).split(" (shared step")[0]
    t = re.split(r":\s|\s\(", t, maxsplit=1)[0].rstrip(":")
    return short(t, 70)


def gist_of(steps, n=200):
    return short("; ".join(headline(s) for s in steps), n)


def payload_summary(m):
    fmt = child(m, "format")
    if fmt is None:
        return "a new message"
    if fmt.get("key"):
        return f"a message from template `{fmt.get('key')}`"
    mt = m.get("media-type", "xml")
    if children(fmt):
        return f"an XML `<{local(children(fmt)[0].tag)}>` message"
    text = fmt.text or ""
    if mt == "json" or text.strip().startswith(("{", "[")):
        parts = []
        for k, const in re.findall(r'"(\w+)"\s*:\s*("[^"$]*"(?=\s*[,}]))?', text):
            parts.append(f"{k}={const}" if const else k)
        return "JSON {" + ", ".join(dict.fromkeys(parts)) + "}" if parts else "a JSON message"
    return f"a {mt} message"


def collect_mediators(idx):
    """fqcn -> analysis dict (java source, jar bytecode or missing), plus direct usages."""
    java_classes, java_by_simple = build_java_index(idx)
    usages = defaultdict(list)
    for art in idx.artifacts:
        for el in art.elem.iter():
            if isinstance(el.tag, str) and local(el.tag) == "class" and el.get("name"):
                props = {p.get("name"): (p.get("value") if p.get("value") is not None else f"expr:{p.get('expression')}")
                         for p in children(el) if local(p.tag) == "property"}
                usages[el.get("name")].append((art, props))
    names = set(usages) | {fq for fq, jc in java_classes.items() if is_mediator(jc, java_by_simple)}
    info = {}
    for fq in names:
        jc = java_classes.get(fq)
        if jc is None:
            cand = java_by_simple.get(fq.split(".")[-1], [])
            jc = cand[0] if len(cand) == 1 else None
        allprops = set()
        for _, p in usages.get(fq, []):
            allprops |= set(p)
        if jc is not None:
            r = analyze_java(jc, java_by_simple, allprops)
            r["kind"] = "java"
        else:
            r = analyze_from_jar(fq, idx.jars) or {"fqcn": fq}
            r["kind"] = "jar" if r.get("from_jar") else "missing"
        r["usages"] = usages.get(fq, [])
        r["purpose"] = mediator_purpose(r)
        info[fq] = r
    return info


def mediator_purpose(r):
    caps = set(r.get("capabilities", []))
    phrases = []
    if r.get("kind") == "missing":
        return "source code not available in this folder"
    if r.get("headers"):
        phrases.append("reads HTTP header " + ", ".join(f"`{h}`" for h in r["headers"]))
    if caps & {"Reads the JSON payload", "Reads the message payload (SOAP/XML)"}:
        phrases.append("reads the message payload")
    if "Uses cryptography / signing / encoding" in caps:
        phrases.append("does cryptographic checks/encoding")
    if "Accesses a database (JDBC)" in caps:
        tables = sorted(set(re.findall(r"(?i)\b(?:FROM|INTO|UPDATE|JOIN)\s+(\w+)", " ".join(r.get("sql", [])))))
        phrases.append("queries the database" + (f" ({', '.join(tables)})" if tables else ""))
    if "Makes outbound HTTP calls" in caps:
        hosts = sorted({url_host(u) for u in r.get("urls", []) + r.get("string_constants", []) if u.startswith("http")})
        phrases.append("calls an external HTTP service" + (f" ({', '.join(hosts)})" if hosts else ""))
    if "Reads/writes files" in caps:
        phrases.append("reads/writes local files")
    if "Talks to messaging systems" in caps:
        phrases.append("talks to a message broker")
    if "Reads registry / local entries" in caps:
        phrases.append("reads registry resources")
    if "Replaces/modifies the payload" in caps:
        phrases.append("rewrites the message payload")
    if "Keeps static/shared state or cache" in caps:
        phrases.append("keeps an in-memory cache")
    if "Reads system properties / env vars" in caps:
        phrases.append("reads JVM system properties / environment")
    for h in r.get("helpers", []):
        hc = set(h["capabilities"]) - caps
        hp = []
        if "Makes outbound HTTP calls" in hc:
            hosts = sorted({url_host(u) for u in h.get("urls", []) if u.startswith("http")})
            hp.append("calls an external HTTP service" + (f" ({', '.join(hosts)})" if hosts else ""))
        if "Accesses a database (JDBC)" in hc:
            hp.append("accesses the database")
        if "Reads/writes files" in hc or "Uses cryptography / signing / encoding" in hc:
            hp.append("loads keys/files")
        if hp:
            phrases.append(" and ".join(hp) + f" (via `{h['fqcn'].split('.')[-1]}`)")
    if r.get("writes_properties"):
        phrases.append("outputs " + ", ".join(f"`{p}`" for p in r["writes_properties"] if p != "TRANSPORT_HEADERS"))
    elif r.get("kind") == "jar":
        consts = [c for c in r.get("string_constants", []) if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", c)]
        if consts:
            phrases.append("works with properties " + ", ".join(f"`{c}`" for c in consts))
    if not phrases:
        return "custom logic (no external calls detected)"
    text = "; ".join(phrases)
    return text[0].upper() + text[1:]


def count_refs(idx):
    counts = defaultdict(int)
    for art in idx.artifacts:
        for el in art.elem.iter():
            if not isinstance(el.tag, str):
                continue
            t = local(el.tag)
            if t == "sequence" and el.get("key"):
                counts[("sequence", el.get("key"))] += 1
            if t == "call-template" and el.get("target"):
                counts[("template", el.get("target"))] += 1
            for a in ("inSequence", "outSequence", "faultSequence", "onError", "receive", "onAccept", "onReject"):
                if el.get(a) and not (el is art.elem and a == "sequence"):
                    counts[("sequence", el.get(a))] += 1
            if el.get("sequence") and t in ("then", "else", "target", "onComplete", "foreach", "inboundEndpoint"):
                counts[("sequence", el.get("sequence"))] += 1
            if t == "parameter" and el.get("name", "").endswith(("reply.sequence", "fault.sequence")):
                counts[("sequence", (el.text or "").strip())] += 1
            if t == "property" and el.get("name") == "sequenceName":
                counts[("sequence", el.get("value"))] += 1
    return counts


class Narrator:
    def __init__(self, idx, mediators):
        self.idx = idx
        self.med = mediators
        counts = count_refs(idx)
        self.shared = {k for k, n in counts.items() if n >= 2}
        self.systems = defaultdict(lambda: {"addr": set(), "users": set()})   # system -> addresses, users
        self.current = ""
        self._gists = {}
        self.processors_by_store = defaultdict(list)
        for p in idx.by_kind.get("messageProcessor", {}).values():
            self.processors_by_store[p.elem.get("messageStore")].append(p)
        # who produces which property (for explaining conditions)
        self.producers = defaultdict(set)
        for fq, r in mediators.items():
            for p in r.get("writes_properties", []):
                self.producers[p].add(humanize(fq))
        for art in idx.artifacts:
            for el in art.elem.iter():
                if not isinstance(el.tag, str):
                    continue
                if local(el.tag) == "script":
                    for p in re.findall(r"setProperty\(\s*[\"']([^\"']+)", el.text or ""):
                        self.producers[p].add("inline script")
                if local(el.tag) == "result" and el.get("name"):
                    self.producers[el.get("name")].add("database lookup")

    # -- helpers -----------------------------------------------------------
    def note_system(self, name, address):
        self.systems[name]["addr"].add(address)
        self.systems[name]["users"].add(self.current)

    def producer_note(self, expr):
        prods = sorted({p for n in ctx_names(expr) for p in self.producers.get(n, ())})
        return f" _(set by {', '.join(prods)})_" if prods else ""

    def ep_detail(self, e, depth=0):
        if e is None:
            return "?"
        if e.get("key"):
            art = self.idx.get("endpoint", e.get("key"))
            return self.ep_detail(art.elem, depth + 1) if art is not None and depth < 3 else f"`{e.get('key')}`"
        for c in children(e):
            t = local(c.tag)
            if t == "http":
                return f"{(c.get('method') or '').upper()} `{c.get('uri-template')}`".strip()
            if t == "address":
                return f"`{c.get('uri')}`" + (" (SOAP)" if (c.get("format") or "").startswith("soap") else "")
            if t == "wsdl":
                return f"WSDL `{c.get('uri')}`"
            if t in ("loadbalance", "failover", "recipientlist"):
                members = [self.ep_detail(x, depth + 1) for x in children(c) if local(x.tag) == "endpoint"]
                label = {"loadbalance": "load-balanced across", "failover": "with failover between",
                         "recipientlist": "sent to all of"}[t]
                return f"{label} " + " / ".join(members)
        return "inline endpoint"

    def human_endpoint(self, ep):
        key = ep.get("key")
        detail = self.ep_detail(ep)
        for u in re.findall(r"`([^`]+)`", detail):
            host = url_host(u)
            if not host or host.startswith("{"):
                self.note_system(humanize(key) + " service" if key else "Dynamic URL", f"`{u}` (decided at runtime)")
            else:
                self.note_system(humanize(key) + " service" if key else host, host)
        if key:
            return f"**{humanize(key)}** service ({detail})"
        return detail

    def branch(self, holder, stack):
        if holder is None:
            return []
        if holder.get("sequence"):
            return self.ref("sequence", holder.get("sequence"), stack)
        return self.narrate(holder, stack) or [S("_(nothing)_")]

    def body_of(self, kind, name):
        art = self.idx.get(kind, name)
        if art is None:
            return None, None
        return art, (child(art.elem, "sequence") if kind == "template" else art.elem)

    def gist(self, kind, name):
        key = (kind, name)
        if key not in self._gists:
            self._gists[key] = "…"      # recursion guard
            art, body = self.body_of(kind, name)
            steps = self.narrate(body, ((kind, name),)) if body is not None else []
            self._gists[key] = gist_of(steps) or "(empty)"
        return self._gists[key]

    def ref(self, kind, name, stack, params=""):
        if not name:
            return []
        if is_dynamic(name):
            return [S(f"Runs a {kind} chosen at runtime (`{name}`)")]
        art, body = self.body_of(kind, name)
        if art is None:
            return [S(f"Runs `{name}` ⚠ _(not found in this project)_")]
        if (kind, name) in stack:
            return [S(f"Repeats **{humanize(name)}** (loop)")]
        label = f"**{humanize(name)}**" + (f" ({params})" if params else "")
        if (kind, name) in self.shared:
            return [S(f"{label} _(shared step, see below)_: {self.gist(kind, name)}", head=humanize(name))]
        sub = self.narrate(body, stack + ((kind, name),))
        if kind == "sequence" and art.elem.get("onError"):
            sub.append(S(f"If anything fails here → **{humanize(art.elem.get('onError'))}**"))
        if len(sub) == 1 and not params:
            return sub
        return [S(label + ":", sub, head=humanize(name))]

    def class_step(self, fq, props):
        r = self.med.get(fq, {"kind": "missing", "fqcn": fq, "purpose": "source code not available"})
        simple = fq.split(".")[-1]
        tag = {"java": "custom Java", "jar": "custom Java, compiled JAR only", "missing": "custom Java, source not found"}[r["kind"]]
        kids = []
        if props:
            kids.append(S("Configured with " + ", ".join(f"{k}=`{short(v, 40)}`" for k, v in props.items())))
        if r.get("messages"):
            kids.append(S("Checks / failure reasons in code: " + "; ".join(f"\"{m}\"" for m in r["messages"][:10])))
        if r.get("stop_conditions"):
            kids.append(S("**Stops the whole flow** (returns false) when " + "; or ".join(f"`{c}`" for c in r["stop_conditions"])))
        elif r.get("returns_false"):
            kids.append(S("**Can stop the whole flow** (returns false)"))
        if "Raises Synapse errors (fault sequence)" in r.get("capabilities", []):
            kids.append(S("On unexpected errors it jumps to the error handler"))
        for u in r.get("urls", []):
            self.note_system(url_host(u), f"called from Java `{simple}`")
        for h in r.get("helpers", []):
            for u in h.get("urls", []):
                self.note_system(url_host(u), f"called from Java `{h['fqcn'].split('.')[-1]}`")
        for c in r.get("string_constants", []):
            if c.startswith("http"):
                self.note_system(url_host(c), f"called from Java `{simple}` (JAR)")
        return S(f"**{humanize(fq)}** _({tag} `{simple}`)_: {r['purpose']}", kids, head=humanize(fq))

    # -- main narration ------------------------------------------------------
    def narrate(self, body, stack):
        steps = []
        st = {"payload": None, "status": None, "captures": [], "headers": []}
        if body is None:
            return steps

        def flush(headers=True):
            if st["captures"]:
                steps.append(S("Captures " + ", ".join(st["captures"])))
                st["captures"] = []
            if headers and st["headers"]:
                steps.append(S("Sets HTTP header " + ", ".join(st["headers"])))
                st["headers"] = []

        def take_payload():
            p, st["payload"] = st["payload"], None
            return p

        for m in children(body):
            t = local(m.tag)
            if t in ("log", "loopback", "description"):
                continue
            if t in ("property", "variable"):
                name = m.get("name")
                if m.get("action") == "remove" or name in TECHNICAL_PROPS:
                    continue
                if name == "HTTP_SC":
                    st["status"] = m.get("value") or human_expr(m.get("expression"))
                elif m.get("expression"):
                    st["captures"].append(f"`{name}` ← {human_expr(m.get('expression'))}")
                continue
            if t == "propertyGroup":
                steps += self.narrate(m, stack)
                continue
            if t == "header":
                if m.get("action") != "remove":
                    st["headers"].append(f"`{m.get('name')}`")
                continue
            if t == "enrich":
                flush()
                src, tgt = child(m, "source"), child(m, "target")
                stype = src.get("type", "custom") if src is not None else ""
                ttype = tgt.get("type", "custom") if tgt is not None else ""
                if stype == "body" and ttype == "property":
                    steps.append(S(f"Saves the current message as `{tgt.get('property')}`"))
                elif stype == "property" and ttype == "body":
                    steps.append(S(f"Restores the message saved in `{src.get('property')}`"))
                elif ttype == "property":
                    steps.append(S(f"Copies data into `{tgt.get('property')}`"))
                else:
                    steps.append(S(f"Adjusts the message (copies {stype} → {ttype})"))
                continue
            if t == "payloadFactory":
                if st["payload"]:
                    steps.append(S(f"Builds {take_payload()}"))
                st["payload"] = payload_summary(m)
                continue
            if t in ("call", "send", "callout"):
                flush(headers=False)
                ep = child(m, "endpoint")
                p = take_payload()
                hdrs = st["headers"]
                st["headers"] = []
                if t == "send" and ep is None:
                    steps.append(S("**Sends the response back** to the client"))
                    continue
                target = self.human_endpoint(ep) if ep is not None else f"`{m.get('serviceURL') or m.get('endpointKey')}`"
                verb = "**Forwards** the request to" if t == "send" else "**Calls**"
                txt = f"{verb} {target}" + (f", sending {p}" if p else "") + (f" (with header {', '.join(hdrs)})" if hdrs else "")
                steps.append(S(txt))
                if m.get("receive"):
                    steps += self.ref("sequence", m.get("receive"), stack)
                continue
            flush()
            if t == "respond":
                txt = "**Responds** to the client"
                if st["status"]:
                    txt += f" with HTTP {st['status']}"
                    st["status"] = None
                p = take_payload()
                steps.append(S(txt + (f": {p}" if p else "")))
            elif t == "drop":
                steps.append(S("**Ends** processing (nothing more is sent)"))
            elif t == "filter":
                if m.get("xpath"):
                    cond = human_expr(m.get("xpath")) + self.producer_note(m.get("xpath"))
                else:
                    cond = f"{human_expr(m.get('source'))} {human_regex(m.get('regex', ''))}" + self.producer_note(m.get("source"))
                then, els = child(m, "then"), child(m, "else")
                if then is None and els is None:
                    steps.append(S(f"**If** {cond}:", self.narrate(m, stack)))
                else:
                    yes = self.branch(then, stack) if then is not None else []
                    no = self.branch(els, stack) if els is not None else []
                    yes = [x for x in yes if x["t"] != "_(nothing)_"]
                    no = [x for x in no if x["t"] != "_(nothing)_"]
                    if yes and no:
                        steps.append(S(f"**Checks** whether {cond}", [S("**Yes →**", yes), S("**No →**", no)]))
                    elif yes:
                        steps.append(S(f"**If** {cond}:", yes, head=f"If {plain(cond)}"))
                    elif no:
                        steps.append(S(f"**Checks** whether {cond}; **if not**:", no, head=f"Checks {plain(cond)}"))
            elif t == "switch":
                kids = []
                for c in children(m):
                    if local(c.tag) == "case":
                        kids.append(S(f"**When** {human_regex(c.get('regex', ''))[3:] if human_regex(c.get('regex', '')).startswith('is ') else human_regex(c.get('regex', ''))}:",
                                      self.narrate(c, stack) or [S("_(nothing)_")]))
                    elif local(c.tag) == "default" and self.narrate(c, stack):
                        kids.append(S("**Otherwise:**", self.narrate(c, stack)))
                steps.append(S(f"**Depending on** {human_expr(m.get('source'))}{self.producer_note(m.get('source'))}:", kids))
            elif t == "sequence":
                steps += self.ref("sequence", m.get("key"), stack) if m.get("key") else self.narrate(m, stack)
            elif t == "call-template":
                params = ", ".join(f"{p.get('name')}={short(p.get('value') or p.get('expression'), 40)}"
                                   for p in children(m) if local(p.tag) == "with-param")
                steps += self.ref("template", m.get("target"), stack, params)
            elif t in ("iterate", "foreach"):
                how = "one by one" if (t == "foreach" or m.get("sequential") == "true") else "in parallel"
                kids = []
                if t == "foreach":
                    kids = self.branch(m, stack) if m.get("sequence") else self.narrate(child(m, "sequence"), stack)
                for tgt in [c for c in children(m) if local(c.tag) == "target"]:
                    kids += self.target_steps(tgt, stack)
                steps.append(S(f"**For each** item in {human_expr(m.get('expression'))} ({how}):", kids))
            elif t == "clone":
                targets = [c for c in children(m) if local(c.tag) == "target"]
                branches = [self.target_steps(tg, stack) for tg in targets]
                bg = m.get("continueParent") == "true"
                head = "**In the background** (main flow continues):" if bg else "**In parallel:**"
                if len(branches) == 1:
                    steps.append(S(head, branches[0]))
                else:
                    steps.append(S(head, [S(f"Branch {i}:", b) for i, b in enumerate(branches, 1)]))
            elif t == "scatter-gather":
                br = [self.narrate(c, stack) for c in children(m) if local(c.tag) == "sequence"]
                steps.append(S("**In parallel** (then combines the results):", [S(f"Branch {i}:", b) for i, b in enumerate(br, 1)]))
            elif t == "aggregate":
                cc, oc = child(m, "completeCondition"), child(m, "onComplete")
                to = cc.get("timeout") if cc is not None else None
                kids = []
                if oc is not None:
                    kids = self.ref("sequence", oc.get("sequence"), stack) if oc.get("sequence") else self.narrate(oc, stack)
                steps.append(S(f"**Waits for all responses**{f' (max {to}s)' if to else ''} and combines them, then:", kids))
            elif t == "class":
                props = {p.get("name"): (p.get("value") if p.get("value") is not None else f"expr {p.get('expression')}")
                         for p in children(m) if local(p.tag) == "property"}
                steps.append(self.class_step(m.get("name"), props))
            elif t == "script":
                if m.get("key"):
                    steps.append(S(f"Runs script `{m.get('key')}` ({m.get('language')})"))
                else:
                    sets = list(dict.fromkeys(re.findall(r"setProperty\(\s*[\"']([^\"']+)", m.text or "")))
                    steps.append(S(f"Runs inline {m.get('language', '')} script" + (f" that decides " + ", ".join(f"`{x}`" for x in sets) if sets else "")))
            elif t in ("xslt", "fastXSLT", "xquery"):
                steps.append(S(f"**Transforms** the message with {t.upper() if t != 'fastXSLT' else 'XSLT'} `{m.get('key')}`"))
            elif t == "datamapper":
                cfg = os.path.splitext(os.path.basename(m.get("config") or ""))[0]
                steps.append(S(f"**Transforms** the data with mapping `{cfg}` ({m.get('inputType')} → {m.get('outputType')})"))
            elif t == "validate":
                schemas = ", ".join(f"`{s.get('key')}`" for s in children(m) if local(s.tag) == "schema")
                fail = child(m, "on-fail")
                steps.append(S(f"**Validates** the request against schema {schemas}",
                               [S("If invalid:", self.narrate(fail, stack))] if fail is not None else []))
            elif t in ("dblookup", "dbreport"):
                ds = next((d.text for d in m.iter() if local(d.tag) == "dsName"), None) or \
                    next((d.text for d in m.iter() if local(d.tag) == "url"), "database")
                sqls = [short(x.text, 100) for x in m.iter() if local(x.tag) == "sql" and x.text]
                self.note_system(f"Database `{ds}`", "JDBC")
                verb = "**Reads from** database" if t == "dblookup" else "**Writes to** database"
                steps.append(S(f"{verb} `{ds}`: " + "; ".join(f"`{q}`" for q in sqls)))
            elif t == "store":
                store = m.get("messageStore")
                p = take_payload() or "the message"
                txt = f"**Queues** {p} in `{store}` for asynchronous delivery"
                for proc in self.processors_by_store.get(store, []):
                    tgt = proc.elem.get("targetEndpoint")
                    txt += f" (delivered by **{humanize(proc.name)}**" + (f" to **{humanize(tgt)}** service" if tgt else "") + ")"
                steps.append(S(txt))
            elif t == "cache":
                if m.get("collector") == "true":
                    steps.append(S("**Caches** the response for later requests"))
                else:
                    steps.append(S(f"**Returns a cached response** if one exists (kept for {m.get('timeout', '?')}s)"))
            elif t in ("makefault", "fault"):
                reason = child(m, "reason")
                rtxt = (reason.get("value") or human_expr(reason.get("expression"))) if reason is not None else ""
                steps.append(S(f"**Returns a SOAP fault**" + (f": \"{rtxt}\"" if rtxt else "")))
            elif t == "throttle":
                steps.append(S("**Applies rate limiting**",
                               [S("If rejected:", self.branch(child(m, "onReject"), stack) if child(m, "onReject") is not None
                                  else self.ref("sequence", m.get("onReject"), stack))] if (m.get("onReject") or child(m, "onReject") is not None) else []))
            elif t in ("in", "out"):
                steps += self.narrate(m, stack)
            elif "." in t:
                conn, op = t.split(".", 1)
                cfg = m.get("configKey")
                details = [f"{local(c.tag)}={short(c.text, 30)}" for c in children(m) if c.text and c.text.strip() and not children(c)][:3]
                self.note_system(f"{conn} connector", f"connection `{cfg}`" if cfg else "connector")
                steps.append(S(f"**{conn.capitalize()} connector**: {op}" + (f" ({', '.join(details)})" if details else "")))
            else:
                steps.append(S(f"Uses the `{t}` mediator"))
        flush()
        if st["payload"]:
            steps.append(S(f"Builds {st['payload']}"))
        if st["status"]:
            steps.append(S(f"Sets the response status to HTTP {st['status']}"))
        return steps

    def target_steps(self, tgt, stack):
        out = []
        if tgt.get("sequence"):
            out += self.ref("sequence", tgt.get("sequence"), stack)
        elif child(tgt, "sequence") is not None:
            out += self.narrate(child(tgt, "sequence"), stack)
        if tgt.get("endpoint"):
            out.append(S(f"**Calls** {self.human_endpoint(ET.Element('endpoint', key=tgt.get('endpoint')))}"))
        elif child(tgt, "endpoint") is not None:
            out.append(S(f"**Calls** {self.human_endpoint(child(tgt, 'endpoint'))}"))
        return out

    def flow_part(self, holder, attr, stack):
        if holder is None:
            return []
        if holder.get(attr):
            return self.ref("sequence", holder.get(attr), stack)
        return self.narrate(child(holder, attr), stack)

    def error_step(self, holder, attr, stack):
        if holder is None:
            return []
        name = holder.get(attr)
        if name:
            return [S(f"**If an error occurs** → {self.ref('sequence', name, stack)[0]['t']}")]
        inline = child(holder, attr)
        if inline is not None and children(inline):
            sub = self.narrate(inline, stack)
            if len(sub) == 1:
                return [S(f"**If an error occurs** → {sub[0]['t']}", sub[0]["c"])]
            return [S("**If an error occurs:**", sub)]
        return []


def render_steps(steps, depth=0):
    out = []
    for i, s in enumerate(steps, 1):
        bullet = f"{i}." if depth == 0 else "-"
        out.append("   " * depth + f"{bullet} {s['t']}")
        out += render_steps(s["c"], depth + 1)
    return out


def entry_trigger(art):
    e = art.elem
    if art.kind == "api":
        return "REST API"
    if art.kind == "proxy":
        return f"SOAP/HTTP service ({e.get('transports', 'http,https')})"
    if art.kind == "inboundEndpoint":
        params = {p.get("name"): (p.text or "").strip() for p in e.iter() if local(p.tag) == "parameter"}
        where = next((v for k, v in params.items() if re.search(r"FileURI|destination|topics|queue|port", k, re.I)), "")
        every = params.get("interval")
        return f"{(e.get('protocol') or 'custom').upper()} listener" + (f" on `{where}`" if where else "") + \
            (f", every {int(every) // 1000}s" if every and every.isdigit() else "")
    if art.kind == "task":
        trig = child(e, "trigger")
        if trig is None:
            return "Scheduled task"
        return "Scheduled " + (cron_text(trig.get("cron")) if trig.get("cron") else f"every {trig.get('interval')}s")
    if art.kind == "messageProcessor":
        params = {p.get("name"): (p.text or "").strip() for p in children(e) if local(p.tag) == "parameter"}
        iv = params.get("interval")
        return f"Queue consumer on `{e.get('messageStore')}`" + (f", every {int(iv) / 1000:g}s" if iv and iv.isdigit() else "")
    return art.kind


def narrate_entry(n, art):
    """Return list of (heading, steps) for an entry artifact."""
    e = art.elem
    stack = ((art.kind, art.name),)
    n.current = f"{humanize(art.name)}"
    out = []
    if art.kind == "api":
        for r in [c for c in children(e) if local(c.tag) == "resource"]:
            path = r.get("uri-template") or r.get("url-mapping") or "/"
            op = f"{r.get('methods', 'ANY')} {e.get('context', '')}{'' if path == '/' else path}"
            n.current = op
            steps = n.flow_part(r, "inSequence", stack)
            out_steps = n.flow_part(r, "outSequence", stack)
            if out_steps:
                steps.append(S("**When the backend responds:**", out_steps))
            steps += n.error_step(r, "faultSequence", stack)
            out.append((f"`{op}`", steps))
    elif art.kind == "proxy":
        tgt = child(e, "target")
        steps = n.flow_part(tgt, "inSequence", stack)
        if tgt is not None and (tgt.get("endpoint") or child(tgt, "endpoint") is not None):
            ep = ET.Element("endpoint", key=tgt.get("endpoint")) if tgt.get("endpoint") else child(tgt, "endpoint")
            steps.append(S(f"**Forwards** the request to {n.human_endpoint(ep)}"))
        out_steps = n.flow_part(tgt, "outSequence", stack)
        if out_steps:
            steps.append(S("**When the backend responds:**", out_steps))
        steps += n.error_step(tgt, "faultSequence", stack)
        out.append((None, steps))
    elif art.kind == "inboundEndpoint":
        params = {p.get("name"): (p.text or "").strip() for p in e.iter() if local(p.tag) == "parameter"}
        steps = []
        if params.get("transport.vfs.ContentType"):
            steps.append(S(f"Picks up `{params['transport.vfs.ContentType']}` files"
                           + (f" (afterwards: {params.get('transport.vfs.ActionAfterProcess')})" if params.get("transport.vfs.ActionAfterProcess") else "")))
        art2, body = n.body_of("sequence", e.get("sequence"))
        steps += n.narrate(body, stack + (("sequence", e.get("sequence")),)) if body is not None else n.ref("sequence", e.get("sequence"), stack)
        if e.get("onError"):
            steps.append(S(f"**If an error occurs** → {n.ref('sequence', e.get('onError'), stack)[0]['t']}"))
        out.append((None, steps))
    elif art.kind == "task":
        props = {p.get("name"): p.get("value") for p in e.iter() if local(p.tag) == "property"}
        seq = props.get("sequenceName")
        if seq:
            art2, body = n.body_of("sequence", seq)
            steps = n.narrate(body, stack + (("sequence", seq),)) if body is not None else n.ref("sequence", seq, stack)
        elif props.get("proxyName"):
            steps = [S(f"Sends a message to proxy **{humanize(props['proxyName'])}**")]
        else:
            steps = [S(f"Runs Java task `{e.get('class')}`")]
        out.append((None, steps))
    elif art.kind == "messageProcessor":
        params = {p.get("name"): (p.text or "").strip() for p in children(e) if local(p.tag) == "parameter"}
        steps = []
        tgt = e.get("targetEndpoint") or params.get("target.endpoint")
        if tgt:
            att = params.get("max.delivery.attempts")
            steps.append(S(f"Takes each message from `{e.get('messageStore')}` and **delivers** it to "
                           f"{n.human_endpoint(ET.Element('endpoint', key=tgt))}" + (f", retrying up to {att} times" if att else "")))
        elif params.get("sequence"):
            steps.append(S(f"Takes each message from `{e.get('messageStore')}` and processes it:", n.ref("sequence", params["sequence"], stack)))
        if params.get("message.processor.reply.sequence"):
            steps.append(S("**On success:**", n.ref("sequence", params["message.processor.reply.sequence"], stack)))
        if params.get("message.processor.fault.sequence"):
            steps.append(S(f"**On failure** → {n.ref('sequence', params['message.processor.fault.sequence'], stack)[0]['t']}"))
        out.append((None, steps))
    return out


def build_summary(idx):
    mediators = collect_mediators(idx)
    n = Narrator(idx, mediators)
    refs = build_references(idx)
    md = ["# Integration Overview (human-readable)\n",
          f"_Generated from `{idx.root}` by synapse_analyzer.py. Numbered steps describe what happens to a message; "
          "technical details are in the full report._\n"]

    projects = sorted({getattr(a, "project", idx.root) for a in idx.artifacts})
    for proj in projects:
        arts = [a for a in idx.artifacts if getattr(a, "project", None) == proj]
        kinds = defaultdict(list)
        for a in arts:
            kinds[a.kind].append(a)
        n.systems = defaultdict(lambda: {"addr": set(), "users": set()})
        md.append(f"## Project: {os.path.basename(proj) or proj}\n")

        # entry points
        entries = [a for k in ENTRY_KINDS for a in sorted(kinds.get(k, []), key=lambda x: x.name)]
        sections, glance = [], []
        for a in entries:
            for heading, steps in narrate_entry(n, a):
                title = f"{humanize(a.name)}" + (f" — {heading}" if heading else "")
                trig = entry_trigger(a)
                gist = gist_of([s for s in steps if not s["t"].startswith("**If an error")], 220)
                glance.append(f"| {title.replace('|', '/')} | {trig} | {gist.replace('|', '/')} |")
                sections.append(f"### {title}\n_Trigger: {trig}_\n")
                sections += render_steps(steps) or ["_(empty)_"]
                sections.append("")

        api_ops = sum(len([r for r in children(a.elem) if local(r.tag) == "resource"]) for a in kinds.get("api", []))
        parts = []
        for k, label in (("api", "REST API"), ("proxy", "SOAP/HTTP proxy"), ("inboundEndpoint", "listener"),
                         ("task", "scheduled job"), ("messageProcessor", "queue consumer")):
            c = len(kinds.get(k, []))
            if c:
                parts.append(f"{c} {label}{'s' if c > 1 else ''}" + (f" ({api_ops} operations)" if k == "api" else ""))
        used_meds = sorted(fq for fq, r in mediators.items() if any(getattr(u[0], "project", None) == proj for u in r["usages"]))
        md.append("**In short:** this project exposes " + (", ".join(parts) or "no entry points")
                  + f", built from {len(kinds.get('sequence', []))} sequences, {len(kinds.get('template', []))} templates"
                  + f" and {len(used_meds)} custom Java mediators.\n")
        md.append("### At a glance\n")
        md.append("| Operation | Trigger | What it does |\n|---|---|---|")
        md += glance
        md.append("")

        # external systems (filled while narrating)
        md.append("### External systems it talks to\n")
        md.append("| System | Address | Used by |\n|---|---|---|")
        for name, v in sorted(n.systems.items(), key=lambda x: x[0].lower()):
            md.append(f"| {name} | {', '.join(sorted(v['addr']))} | {', '.join(sorted(v['users']))} |")
        md.append("")

        md.append("## Flows\n")
        md += sections

        # shared steps
        shared = sorted((k, nm) for (k, nm) in n.shared if n.idx.get(k, nm) is not None
                        and getattr(n.idx.get(k, nm), "project", None) == proj)
        if shared:
            md.append("## Shared steps\n_Used from several places; described once here._\n")
            for kind, name in shared:
                art, body = n.body_of(kind, name)
                n.current = humanize(name)
                params = [p.get("name") for p in children(art.elem) if local(p.tag) == "parameter"] if kind == "template" else []
                users = sorted({humanize(u.split(":", 1)[1]) for u in refs.get((kind, name), set()) if u != f"{kind}:{name}"})
                md.append(f"### {humanize(name)}" + (f" ({', '.join(params)})" if params else ""))
                md.append(f"_{kind} `{name}` — used by: {', '.join(users) or '-'}_\n")
                steps = n.narrate(body, ((kind, name),))
                if kind == "sequence" and art.elem.get("onError"):
                    steps.append(S(f"If anything fails here → **{humanize(art.elem.get('onError'))}**"))
                md += render_steps(steps) or ["_(empty)_"]
                md.append("")

        # custom java
        md.append("## Custom Java mediators\n")
        proj_meds = [fq for fq, r in mediators.items()
                     if any(getattr(u[0], "project", None) == proj for u in r["usages"])
                     or (r.get("file") and os.path.abspath(r["file"]).startswith(proj))]
        if not proj_meds:
            md.append("_None._\n")
        for fq in sorted(proj_meds):
            r = mediators[fq]
            where = sorted({humanize(u[0].name) for u in r["usages"]})
            md.append(f"### {humanize(fq)} (`{fq.split('.')[-1]}`)\n")
            md.append(f"{r['purpose']}.\n")
            md.append(f"- **Used in:** {', '.join(where) if where else '⚠ nowhere (unused code)'}")
            if r.get("config_properties"):
                md.append(f"- **Settings:** {', '.join(r['config_properties'])}")
            needs = [f"`{p}`" for p in r.get("reads_properties", []) if p != "TRANSPORT_HEADERS"]
            needs += [f"HTTP header `{h}`" for h in r.get("headers", [])]
            if needs:
                md.append(f"- **Needs:** {', '.join(needs)}")
            if r.get("messages"):
                md.append("- **Rules / failure reasons:** " + "; ".join(f"\"{m}\"" for m in r["messages"]))
            if r.get("stop_conditions"):
                md.append("- **Stops the flow when:** " + "; ".join(f"`{c}`" for c in r["stop_conditions"]))
            elif r.get("returns_false"):
                md.append("- **Can stop the flow** (returns false)")
            if r["kind"] == "jar":
                md.append(f"- _No source code; summary based on compiled class in `{os.path.basename(r.get('file', ''))}`._")
            if r["kind"] == "missing":
                md.append("- ⚠ _Source and JAR not found in this folder._")
            md.append("")

        # notes
        notes = []
        for (kind, name), users in sorted(refs.items()):
            if kind in ("sequence", "template", "endpoint") and idx.get(kind, name) is None and not is_dynamic(name):
                if any(getattr(idx.get(*u.split(":", 1)), "project", None) == proj for u in users if idx.get(*u.split(":", 1))):
                    notes.append(f"**{humanize(name)}** (`{name}`) is used by {', '.join(humanize(u.split(':', 1)[1]) for u in sorted(users))} but does not exist in this project.")
        for a in kinds.get("sequence", []):
            if not refs.get(("sequence", a.name)) and a.name not in ("main", "fault"):
                notes.append(f"Sequence **{humanize(a.name)}** (`{a.name}`) is never used.")
        for a in kinds.get("endpoint", []):
            if not refs.get(("endpoint", a.name)):
                notes.append(f"Endpoint **{humanize(a.name)}** (`{a.name}`) is never used.")
        for fq in sorted(proj_meds):
            if not mediators[fq]["usages"]:
                notes.append(f"Java mediator **{humanize(fq)}** exists in code but no flow uses it.")
        md.append("## Things to note\n")
        md += [f"- {x}" for x in notes] or ["- Nothing unusual found."]
        md.append("")
    return "\n".join(md) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Offline analyzer for WSO2/Apache Synapse integration projects.")
    ap.add_argument("folder", help="Folder to scan (can contain one or many projects)")
    ap.add_argument("-o", "--output", default="synapse_report.md", help="Markdown report path (default: synapse_report.md)")
    ap.add_argument("--json", help="Also write structured results to this JSON file")
    ap.add_argument("-s", "--summary", default="synapse_summary.md",
                    help="Human-readable overview path (default: synapse_summary.md)")
    ap.add_argument("--no-expand", action="store_true", help="Do not inline referenced sequences in flows")
    ap.add_argument("--include-target", action="store_true", help="Also scan 'target' build folders")
    args = ap.parse_args()

    if not os.path.isdir(args.folder):
        sys.exit(f"Not a folder: {args.folder}")

    idx = scan(args.folder, include_target=args.include_target)
    if not idx.artifacts:
        print("No Synapse artifacts found. Check the folder path.")
    report, data = build_report(idx, expand=not args.no_expand)

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(report)
    with open(args.summary, "w", encoding="utf-8") as fh:
        fh.write(build_summary(idx))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)

    counts = ", ".join(f"{len(v)} {k}" for k, v in sorted(idx.by_kind.items()))
    print(f"Found: {counts or 'nothing'}; {len(data['class_mediators'])} class mediator(s) analysed")
    print(f"Technical report : {os.path.abspath(args.output)}")
    print(f"Readable summary : {os.path.abspath(args.summary)}")
    if args.json:
        print(f"JSON             : {os.path.abspath(args.json)}")


if __name__ == "__main__":
    main()
