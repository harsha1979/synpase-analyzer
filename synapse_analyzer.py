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
  4. Writes a Markdown report (and optionally JSON).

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
    found = False
    for e in elems:
        kind = local(e.tag)
        if kind not in TOP_LEVEL_KINDS:
            continue
        name = e.get("name") or e.get("key") or os.path.splitext(os.path.basename(path))[0]
        idx.add(Artifact(kind, name, path, e))
        found = True
    if found:
        idx.project_roots.add(find_project_root(path, idx.root))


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
        self.class_usages = defaultdict(list)   # fqcn -> [(artifact, {prop: value})]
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
            if m.get("sequential") or m.get("continueParent"):
                s += f" (sequential={m.get('sequential', 'false')}, continueParent={m.get('continueParent', 'false')})"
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
            self.class_usages[name].append((str(self._current), props))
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
            out.append(L(depth, f"**cache** (timeout {m.get('timeout', '?')}s, collector={m.get('collector', 'false')})" + note))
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
                out.append(f"\n#### `{r.get('methods', 'ANY')} {e.get('context', '')}{'' if path == '/' and r.get('uri-template') is None else path}`\n")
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
    ("Reads message context properties", r"\.getProperty\s*\("),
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


def outline(body, max_lines=45):
    lines = []
    base = None
    for raw in body.splitlines():
        if not raw.strip() or raw.strip() in ("{", "}"):
            continue
        if OUTLINE_LINE.match(raw):
            indent = len(raw) - len(raw.lstrip())
            base = indent if base is None else min(base, indent)
            lines.append((indent, short(raw.strip(), 120)))
    if not lines:
        return []
    res = [" " * max(0, (i - base)) + s for i, s in lines]
    if len(res) > max_lines:
        res = res[:max_lines] + [f"... ({len(res) - max_lines} more lines)"]
    return res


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
    res["reads_properties"] = literal_names(r"getProperty\s*\(\s*\"([^\"]+)\"", flow_text or whole)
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
    res["outline"] = outline(body)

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
                                    "public_methods": sorted(n for n in h.methods if not n.startswith("_"))[:15]})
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
        text = outp.replace("/", ".")
        caps = [label for label, rx in CAPABILITIES if re.search(rx, text)]
        res.update({"methods": sorted(set(methods)), "string_constants": strings[:40],
                    "invoked": [i.replace("/", ".") for i in invoked if not i.startswith("java/lang/StringBuilder")][:60],
                    "capabilities": caps})
        res["summary"] = (f"Analysed bytecode from `{os.path.basename(jar)}` (no source). Methods: {', '.join(sorted(set(methods)))}. "
                          + ("Main activities: " + "; ".join(c.lower() for c in caps) + "." if caps else ""))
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
    used = dict(renderer.class_usages)
    # include mediator classes in source that are never referenced from XML
    for fq, jc in java_classes.items():
        if fq not in used and is_mediator(jc, java_by_simple):
            used[fq] = []
    if not used:
        md.append("_No class mediators found._\n")
    for fqcn in sorted(used):
        usages = used[fqcn]
        md.append(f"### `{fqcn}`\n")
        if usages:
            md.append("Used in: " + ", ".join(sorted({f"`{u[0]}`" for u in usages})) + "  ")
            all_props = {}
            for _, p in usages:
                all_props.update(p)
            if all_props:
                md.append("Configured with: " + ", ".join(f"`{k}`=`{short(v, 50)}`" for k, v in all_props.items()) + "\n")
            else:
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


def main():
    ap = argparse.ArgumentParser(description="Offline analyzer for WSO2/Apache Synapse integration projects.")
    ap.add_argument("folder", help="Folder to scan (can contain one or many projects)")
    ap.add_argument("-o", "--output", default="synapse_report.md", help="Markdown report path (default: synapse_report.md)")
    ap.add_argument("--json", help="Also write structured results to this JSON file")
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
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)

    counts = ", ".join(f"{len(v)} {k}" for k, v in sorted(idx.by_kind.items()))
    print(f"Found: {counts or 'nothing'}; {len(data['class_mediators'])} class mediator(s) analysed")
    print(f"Report written to {os.path.abspath(args.output)}" + (f" and {os.path.abspath(args.json)}" if args.json else ""))


if __name__ == "__main__":
    main()
