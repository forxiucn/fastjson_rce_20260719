# Fastjson 1.2.83 Source Audit Notes

Scope:

- Source: `vendor/fastjson-1.2.83`
- Main file: `src/main/java/com/alibaba/fastjson/parser/ParserConfig.java`
- Parser entry points: `DefaultJSONParser`, `MapDeserializer`, `JavaBeanDeserializer`, `ThrowableDeserializer`

## Public Disclosure Boundary

The X post and the WeChat screenshot state that a gadget-free RCE exists in
Fastjson 1.2.83 and older releases. The core payload is not public in the
materials available here. This project therefore demonstrates the vulnerable
primitive, not the undisclosed bypass.

## Confirmed Risk Primitive

Fastjson treats `@type` as a special key. When special-key detection is enabled,
the parser reads the type name from JSON and calls:

```java
ParserConfig.checkAutoType(typeName, expectClass, features)
```

If that method returns a class, Fastjson instantiates it and binds JSON fields by
calling constructors, setters, fields, or framework-supported creators. Any class
with side effects during those paths can become a sink.

In this lab, the sink is deliberately simple:

```json
{"@type":"lab.fastjson.vuln.DemoRceGadget","markerPath":"/tmp/fastjson-rce-marker.txt"}
```

The setter writes a marker and runs `id` inside the container.

## Important `checkAutoType` Branches

In `ParserConfig#checkAutoType`:

1. AutoType check handlers run first. A handler that returns a class bypasses the
   later accept/deny logic for that type.
2. SafeMode short-circuits the whole feature and throws before type resolution.
3. Type names are length-checked and normalized by replacing `$` with `.`.
4. Internal deny hashes are checked before normal accept/deny checks.
5. If `autoTypeSupport` or an expected class is present, Fastjson checks accept
   and deny hash prefixes while walking the type name.
6. Already cached mappings and registered mappings are consulted.
7. Some dangerous base types are blocked even after class loading:
   `ClassLoader`, `DataSource`, and `RowSet`.
8. If `autoTypeSupport` is false and no safe path matched, Fastjson rejects the
   type unless it is handled by a special case such as Throwable parsing.

This means the general vulnerability surface is not only a single blacklist
miss. It is the combination of:

- attacker-controlled `@type`;
- automatic class resolution;
- cache/accept/expect-class behavior;
- JavaBean construction and property binding side effects;
- application dependencies that introduce classes with risky behavior.

## Reproduction Assessment

Based on the public materials available here, I cannot honestly reproduce the
undisclosed X/WeChat claim as a standalone "gadget-free + blacklist bypass" RCE.
The article screenshot redacts the payload, and the public X post does not
provide the bypass details.

What can be reproduced from source and verified in this lab:

- `@type` is a privileged parser feature, not ordinary JSON data.
- With AutoType enabled and an allowed class prefix, Fastjson can resolve an
  attacker-supplied class name.
- Once a class is resolved, JavaBean binding can execute constructors, setters,
  fields, creators, and deserializers with side effects.
- SafeMode blocks AutoType early, before class loading.

What is not proven by this lab:

- a new 1.2.83 blacklist bypass;
- a dependency-free, arbitrary command execution primitive inside Fastjson
  itself;
- the undisclosed payload shown blurred in the WeChat article.

## "No Gadget" Classification

From this source audit, the most defensible classification is:

> likely "no traditional third-party gadget", not "no side-effect class at all".

Reasoning:

- Fastjson 1.2.83 does not contain a direct command execution sink in the
  AutoType path. The path resolves a class, loads it, and delegates to
  deserializers.
- `DefaultJSONParser` only promotes `@type` into a class resolution request.
- `ParserConfig#checkAutoType` only returns a `Class<?>` or rejects it.
- `JavaBeanDeserializer` and related deserializers are where constructors,
  setters, fields, custom creators, or custom deserializers become observable.
- Therefore, any RCE still needs some class behavior with side effects. That
  class might be in the JDK, Fastjson support modules, or application code, but
  the audited Fastjson core path does not itself execute commands.

Possible meanings of the public "no gadget" claim, ranked by source evidence:

1. **No historical third-party gadget**: plausible. A new class path may avoid
   old deny-list entries such as common dependency gadgets.
2. **No blacklist-listed gadget**: plausible. The defense is hash-prefix based,
   and an unlisted class with dangerous behavior would not be blocked by name.
3. **No application-specific gadget**: unproven. The redacted payload may still
   require a JDK or library class with side effects.
4. **No side-effect class at all**: not supported by the audited source. The
   parser core does not expose a direct exec/eval sink.

The strongest defensive statement is:

> Even if the public claim is accurate, the source suggests it is a new AutoType
> reachability or type-resolution path to a side-effect class, not a direct
> command execution primitive embedded in Fastjson's parser.

For a talk, phrase the finding as:

> Fastjson 1.x still has a dangerous AutoType attack surface. The public 2026
> disclosure claims a new 1.2.83 bypass, but its payload is not public. This lab
> demonstrates the underlying parser primitive and the defensive code paths that
> should be audited or disabled.

## Audit Hotspots For Further Defensive Review

These are the source areas most relevant to explaining or fixing the class of
issues:

- `DefaultJSONParser`: detects `@type` and calls `ParserConfig#checkAutoType`
  unless `DisableSpecialKeyDetect` or `IgnoreAutoType` is enabled.
- `MapDeserializer`: handles `@type` specially, but falls back to `HashMap` in
  SafeMode or when `checkAutoType` rejects the type.
- `JavaBeanDeserializer`: handles `@type` with an `expectClass`, which changes
  `checkAutoType` behavior through `expectClassFlag`.
- `ThrowableDeserializer`: uses `Throwable.class` as `expectClass`, a historical
  Fastjson risk area because exception classes often have unusual constructors
  and properties.
- `ParserConfig#addAutoTypeCheckHandler`: handlers run before SafeMode and
  accept/deny checks in `checkAutoType`; application code should avoid adding
  permissive handlers.
- `TypeUtils` class mappings and `ParserConfig#typeMapping`: cached or
  registered mappings can affect later resolution.

## Fix and Mitigation Guidance

Preferred:

- Migrate to Fastjson 2 where feasible.
- Avoid parsing untrusted JSON with Fastjson 1.x AutoType enabled.
- Use strict DTO binding instead of parsing into `Object`, `Map`, or broad base
  types.

For legacy 1.x:

- Enable SafeMode:

```java
ParserConfig.getGlobalInstance().setSafeMode(true);
```

- Or set the JVM property:

```bash
-Dfastjson.parser.safeMode=true
```

- Use a `noneautotype` build if compatible with the deployed version.
- Reject untrusted input containing `@type` at the edge, but treat this as a
  compensating control, not the main fix.
- Remove unnecessary dependencies that expose gadget-like side effects.

## Code Review Checklist

Search application code for:

```text
JSON.parse(...)
JSON.parseObject(...)
JSON.parseArray(...)
ParserConfig.getGlobalInstance().setAutoTypeSupport(true)
ParserConfig.getGlobalInstance().addAccept(...)
Feature.SupportAutoType
@type
```

High-risk patterns:

- `JSON.parseObject(body, Object.class)`
- `JSON.parse(body)` on request bodies
- global AutoType enabled
- broad accept-list prefixes
- parsing into `Throwable`, interfaces, abstract classes, `Object`, `Map`, or
  generic containers from untrusted input
