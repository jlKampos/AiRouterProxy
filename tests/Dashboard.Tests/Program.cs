using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AIRouterProxy;
using AiRouterProxy.AdminPersistence;
using AiRouterProxy.AdminServices;
using AiRouterProxy.AdminUi;
using AiRouterProxy.AdminValidation;
using AiRouterProxy.Dashboard.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RouteOptions = AIRouterProxy.RouteOptions;

class Program
{
    static int _passed = 0;
    static int _failed = 0;

    static readonly List<string> _tmpRoots = new();

    static void Check(string name, bool cond)
    {
        if (cond) { _passed++; Console.WriteLine($"PASS  {name}"); }
        else { _failed++; Console.WriteLine($"FAIL  {name}"); }
    }

    static void CheckTrue(string name, Func<bool> fn) => Check(name, fn());

    static string TempRoot()
    {
        var dir = Path.Combine(Path.GetTempPath(), "airproxy-dash-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _tmpRoots.Add(dir);
        return dir;
    }

    /// <summary>All messages that could reach the UI/API, joined - used to prove secrets never surface.</summary>
    static string SafeText(AdminResult r)
        => string.Join(" | ", new[] { r.Message }.Concat(r.Errors ?? Array.Empty<string>()).Concat(r.Warnings ?? Array.Empty<string>()));

    /// <summary>Builds a real DashboardAdminService against a throwaway temp layout (dev layout: config next to base).</summary>
    static (DashboardAdminService Service, string Root, string ConfigDir) MakeService(ProxyOptions options, ReloadConfirmer? confirmer = null)
    {
        var (service, root, configDir, _, _) = MakeServiceWithStore(options, confirmer);
        return (service, root, configDir);
    }

    /// <summary>Same as MakeService but also exposes the ActivityStore and the fake Event Log seam (log-clearing tests).</summary>
    static (DashboardAdminService Service, string Root, string ConfigDir, ActivityStore Store, FakeEventLogStore EventLogs) MakeServiceWithStore(ProxyOptions options, ReloadConfirmer? confirmer = null)
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var activity = new ActivityStore();
        var eventLogs = new FakeEventLogStore();
        var service = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(options),
            paths,
            backups,
            confirmer ?? new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            activity,
            eventLogs,
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);
        return (service, root, root, activity, eventLogs);
    }

    static void Main()
    {
        TestRouteValidator();
        TestRouteValidatorTransport();
        TestRouteDraftProjection();
        TestRouteRenamePreservesSections();
        TestRouteSavePreserves();
        TestRouteForwardClientHeaders();
        TestKeyValidator();
        TestSecurityValidator();
        TestSecurityValidatorForensics();
        TestImportValidator();
        TestAdminHash();
        TestAtomicWriter();
        TestConfigBackup();
        TestReloadConfirmer();
        TestKeyMetaStore();
        TestAuditLog();
        TestDashboardPaths();
        TestServicePipeline();
        TestSecretsNeverLeak();
        TestImportRollbackScope();
        TestConcurrentWrites();
        TestApplySecurityNullSections();
        TestReloadConfirmRestoreSignaling();
        TestEnsureRouteKeyRef();
        TestRouteKeyRefCatalog();
        TestFreshKeyRefUsableBeforeWatcherReload();
        TestImportSurfacesKeyRefWarnings();
        TestValidateImportSeesDiskKeyRefs();
        TestImportSanitizesSecurity();
        TestEmptyImportBundle();
        TestSecurityWrongTypesAndCaseInsensitive();
        TestImportTransactionalRollback();
        TestImportSaveAtomicFailureRollsBack();
        TestReloadConfirmRestoreFailedSignaling();
        TestConfigFileReader();
        TestLogClearing();
        TestClearDetections();
        TestAttestationAdmin();
        TestForensicsRoundTrip();
        TestForensicsPersistence();
        TestForensicsPurgeScope();
        TestDetectionViewRoundTrip();
        TestDetectionPattern();
        TestLogClearingResilience();
        TestLogClearingSafety();
        TestLogClearingLoggingFailure();
        TestUiSessionManager();
        TestUiSessionMiddleware();

        foreach (var dir in _tmpRoots)
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
        }

        Console.WriteLine();
        Console.WriteLine($"RESULT: {_passed} PASS, {_failed} FAIL");
        Environment.ExitCode = _failed == 0 ? 0 : 1;
    }

    // --------------------------------------------------------------
    static void TestRouteValidator()
    {
        RouteDraft Make(string name, string prefix, string keyRef = "", Dictionary<string, string>? headers = null)
            => new(name, prefix, "https://api.example.com", keyRef, null, 0, 0, headers);

        var known = new HashSet<string>(StringComparer.Ordinal) { "ref-a" };
        var configured = new HashSet<string>(StringComparer.Ordinal) { "ref-a" };

        // Prefix conflicts: exact duplicate and nested segment both overlap.
        var dup = new List<RouteDraft> { Make("a", "/v1"), Make("b", "/v1") };
        RouteValidator.Validate(dup, known, out var dupErrors, out _, configured);
        CheckTrue("route: duplicate prefix conflict", () => dupErrors.Any(e => e.Contains("overlap", StringComparison.OrdinalIgnoreCase)));

        var nested = new List<RouteDraft> { Make("a", "/v1"), Make("b", "/v1/models") };
        RouteValidator.Validate(nested, known, out var nestedErrors, out _, configured);
        CheckTrue("route: nested prefix conflict", () => nestedErrors.Any(e => e.Contains("overlap", StringComparison.OrdinalIgnoreCase)));

        var okPair = new List<RouteDraft> { Make("a", "/v1/model"), Make("b", "/v1/models") };
        RouteValidator.Validate(okPair, known, out var okErrors, out _, configured);
        CheckTrue("route: sibling prefixes no conflict", () => okErrors.Count == 0);

        // "" (default) prefix: at most one, coexists with others.
        var twoDefaults = new List<RouteDraft> { Make("a", ""), Make("b", ""), Make("c", "/x") };
        RouteValidator.Validate(twoDefaults, known, out var defErrors, out _, configured);
        CheckTrue("route: two default prefixes rejected", () => defErrors.Any(e => e.Contains("default", StringComparison.OrdinalIgnoreCase)));

        var oneDefault = new List<RouteDraft> { Make("a", ""), Make("b", "/x") };
        RouteValidator.Validate(oneDefault, known, out var oneErrors, out _, configured);
        CheckTrue("route: default coexists", () => oneErrors.Count == 0);

        // keyRef must be declared; an undeclared ref is a WARNING (route saved but inactive),
        // never an error - the startup validation only warns and the proxy keeps running.
        var missingRef = new List<RouteDraft> { Make("a", "/x", keyRef: "OPENROUTER") };
        RouteValidator.Validate(missingRef, known, out var ghostErrors, out var ghostWarnings, configured);
        CheckTrue("route: keyRef missing is not an error", () => ghostErrors.Count == 0);
        CheckTrue("route: keyRef missing warns inactive + Keys panel", () => ghostWarnings.Count == 1
            && ghostWarnings[0].Contains("inactive", StringComparison.OrdinalIgnoreCase)
            && ghostWarnings[0].Contains("declared in the Keys panel", StringComparison.Ordinal));

        var inactive = new List<RouteDraft> { Make("a", "/x", keyRef: "ref-a") };
        RouteValidator.Validate(inactive, known, out _, out var warnList, new HashSet<string>(StringComparer.Ordinal)); // declared but NOT configured
        CheckTrue("route: declared-but-unset keyRef warns", () => warnList.Count == 1 && warnList[0].Contains("inactive until the key is set", StringComparison.OrdinalIgnoreCase));

        // Empty keyRef (default route) is always clean: no error, no warning.
        var emptyRef = new List<RouteDraft> { Make("a", "/x", keyRef: "") };
        RouteValidator.Validate(emptyRef, known, out var emptyErrors, out var emptyWarnings, configured);
        CheckTrue("route: empty keyRef has no error/warning", () => emptyErrors.Count == 0 && emptyWarnings.Count == 0);

        // A whitespace-only keyRef is NOT the empty (global) key: the kernel would look up a
        // RouteKeys name that can never exist and the route would never resolve a key.
        // Reject the shape with one clear error - and no "not declared" warning on top.
        var blankRef = new List<RouteDraft> { Make("a", "/x", keyRef: " ") };
        RouteValidator.Validate(blankRef, known, out var blankErrors, out var blankWarnings, configured);
        CheckTrue("route: whitespace-only keyRef is an error", () => blankErrors.Count == 1
            && blankErrors[0].Contains("is invalid", StringComparison.Ordinal)
            && blankErrors[0].Contains("global key", StringComparison.Ordinal));
        CheckTrue("route: whitespace-only keyRef does not warn too", () => blankWarnings.Count == 0);

        var innerSpaceRef = new List<RouteDraft> { Make("a", "/x", keyRef: "OPEN ROUTER") };
        RouteValidator.Validate(innerSpaceRef, known, out var innerSpaceErrors, out var innerSpaceWarnings, configured);
        CheckTrue("route: keyRef with inner space is an error", () => innerSpaceErrors.Count == 1
            && innerSpaceWarnings.Count == 0);

        // Reserved headers are refused.
        var badHeader = new List<RouteDraft> { Make("a", "/x", headers: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Authorization"] = "Bearer x" }) };
        RouteValidator.Validate(badHeader, known, out var headerErrors, out _, configured);
        CheckTrue("route: reserved header rejected", () => headerErrors.Any(e => e.Contains("reserved", StringComparison.OrdinalIgnoreCase)));

        var okHeader = new List<RouteDraft> { Make("a", "/x", headers: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["anthropic-version"] = "2023-06-01" }) };
        RouteValidator.Validate(okHeader, known, out var headerOk, out _, configured);
        CheckTrue("route: custom header accepted", () => headerOk.Count == 0);

        // Name + upstream requirements.
        var noName = new List<RouteDraft> { new("", "/x", "https://api.example.com", "") };
        RouteValidator.Validate(noName, known, out var nnErrors, out _, configured);
        CheckTrue("route: name required", () => nnErrors.Any(e => e.Contains("name is required", StringComparison.OrdinalIgnoreCase)));

        var badUpstream = new List<RouteDraft> { new("a", "/x", "not-a-url", "") };
        RouteValidator.Validate(badUpstream, known, out var upErrors, out _, configured);
        CheckTrue("route: upstream must be absolute http(s)", () => upErrors.Any(e => e.Contains("upstream", StringComparison.OrdinalIgnoreCase)));

        // Names that only differ in surrounding whitespace collide in the trimmed merge.
        var paddedNames = new List<RouteDraft> { Make("a", "/x"), Make(" a ", "/y") };
        RouteValidator.Validate(paddedNames, known, out var paddedErrors, out _, configured);
        CheckTrue("route: whitespace-only name difference rejected", () => paddedErrors.Any(e => e.Contains("ignoring surrounding whitespace", StringComparison.OrdinalIgnoreCase)));

        var distinctNames = new List<RouteDraft> { Make("a", "/x"), Make("b", "/y") };
        RouteValidator.Validate(distinctNames, known, out var distinctErrors, out _, configured);
        CheckTrue("route: distinct names accepted", () => distinctErrors.Count == 0);
    }

    // --------------------------------------------------------------
    static void TestKeyValidator()
    {
        CheckTrue("key: valid ref", () => KeyValidator.ValidateRef("openai-main_2", out _));
        CheckTrue("key: ref too long", () => !KeyValidator.ValidateRef(new string('a', 65), out _));
        CheckTrue("key: ref with whitespace", () => !KeyValidator.ValidateRef("open ai", out _));
        CheckTrue("key: ref invalid char", () => !KeyValidator.ValidateRef("ref#1", out _));
        CheckTrue("key: empty ref", () => !KeyValidator.ValidateRef("", out _));
        CheckTrue("key: null ref", () => !KeyValidator.ValidateRef(null, out _));

        CheckTrue("key: secret ok", () => KeyValidator.ValidateSecret("sk-abc123", out _));
        CheckTrue("key: secret empty", () => !KeyValidator.ValidateSecret("", out _));
        CheckTrue("key: secret too long", () => !KeyValidator.ValidateSecret(new string('k', 1025), out _));
        CheckTrue("key: secret not trimmed (bytes kept)", () => KeyValidator.ValidateSecret("  sk-abc  ", out _));

        CheckTrue("key: empty local list ok", () => KeyValidator.ValidateLocalKeys(new List<string>(), out _));
        CheckTrue("key: null local list ok", () => KeyValidator.ValidateLocalKeys(null, out _));
        CheckTrue("key: bad local entry flagged", () =>
        {
            var no = !KeyValidator.ValidateLocalKeys(new List<string> { "good", "" }, out var errors);
            return no && errors.Count == 1 && errors[0].Contains("Local key #2", StringComparison.Ordinal);
        });
    }

    // --------------------------------------------------------------
    static void TestSecurityValidator()
    {
        var goodRed = JsonNode.Parse("{\"enabled\":true,\"mask\":\"**\",\"notifyInResponse\":true,\"detect\":{\"byFieldName\":true,\"byFormats\":true,\"byKeyValueContext\":true,\"byLongStrings\":true,\"exemptBase64\":true,\"entropyThreshold\":3.5},\"allow\":[\"^ACME-\"]}");
        var goodInsp = JsonNode.Parse("{\"enabled\":true,\"defaultAction\":\"block\",\"invalidJson\":\"warn\",\"byContentType\":{\"application/json\":\"inspect\"}}");
        CheckTrue("security: valid sections pass", () => SecurityValidator.Validate(goodRed, goodInsp, out _));

        CheckTrue("security: bad defaultAction", () =>
        {
            var no = !SecurityValidator.Validate(goodRed, JsonNode.Parse("{\"defaultAction\":\"run\"}"), out var errors);
            return no && errors.Count > 0 && errors[0].Contains("block, pass, inspect", StringComparison.Ordinal);
        });
        CheckTrue("security: bad invalidJson", () => !SecurityValidator.Validate(goodRed, JsonNode.Parse("{\"invalidJson\":\"foo\"}"), out _));
        CheckTrue("security: empty media type key", () => !SecurityValidator.Validate(goodRed, JsonNode.Parse("{\"byContentType\":{\"\":\"block\"}}"), out _));
        CheckTrue("security: invalid allow regex", () => !SecurityValidator.Validate(JsonNode.Parse("{\"allow\":[\"(\"]}"), goodInsp, out _));
        CheckTrue("security: entropy out of range", () => !SecurityValidator.Validate(JsonNode.Parse("{\"detect\":{\"entropyThreshold\":9.5}}"), null, out _));
        CheckTrue("security: non-boolean enabled", () => !SecurityValidator.Validate(JsonNode.Parse("{\"enabled\":\"yes\"}"), null, out _));
        CheckTrue("security: entropy in range ok", () => SecurityValidator.Validate(JsonNode.Parse("{\"detect\":{\"entropyThreshold\":0}}"), null, out _));
        CheckTrue("security: null sections pass", () => SecurityValidator.Validate(null, null, out _));
    }

    // --------------------------------------------------------------
    // Detection forensics: Redaction.forensics validation + sanitize projection.
    // --------------------------------------------------------------
    static void TestSecurityValidatorForensics()
    {
        CheckTrue("forensics: capacity 9 rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":9}}"), null, out _));
        CheckTrue("forensics: capacity 10 accepted", () =>
            SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":10}}"), null, out _));
        CheckTrue("forensics: capacity 1000 accepted", () =>
            SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":1000}}"), null, out _));
        CheckTrue("forensics: capacity 1001 rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":1001}}"), null, out _));
        CheckTrue("forensics: capacity 10.5 rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":10.5}}"), null, out _));
        CheckTrue("forensics: capacity non-number rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"capacity\":\"abc\"}}"), null, out _));
        CheckTrue("forensics: enabled non-boolean rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"enabled\":\"yes\"}}"), null, out _));
        CheckTrue("forensics: non-object rejected", () =>
            !SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":true}"), null, out _));
        CheckTrue("forensics: enabled+capacity accepted", () =>
            SecurityValidator.Validate(JsonNode.Parse("{\"forensics\":{\"enabled\":true,\"capacity\":500}}"), null, out _));

        // SanitizeRedaction keeps enabled+capacity and drops unknown properties (nested and top-level).
        var sanitized = SecurityValidator.SanitizeRedaction(JsonNode.Parse(
            "{\"enabled\":true,\"forensics\":{\"enabled\":true,\"capacity\":300,\"smuggled\":\"x\"},\"unknown\":1}"));
        CheckTrue("forensics: sanitize keeps enabled+capacity", () => sanitized is not null
            && sanitized["forensics"] is JsonObject forensics
            && forensics["enabled"] is JsonValue enabledValue && enabledValue.TryGetValue<bool>(out var enabled) && enabled
            && forensics["capacity"] is JsonValue capacityValue && capacityValue.TryGetValue<int>(out var capacity) && capacity == 300);
        CheckTrue("forensics: sanitize drops unknown nested property", () => sanitized?["forensics"] is JsonObject forensics
            && forensics.Count == 2
            && forensics["smuggled"] is null);
        CheckTrue("forensics: sanitize drops unknown top-level property", () => sanitized?["unknown"] is null);

        // Regression: a Redaction section without forensics stays valid (defaults off/200 apply).
        CheckTrue("forensics: absent section still valid", () => SecurityValidator.Validate(
            JsonNode.Parse("{\"enabled\":true,\"detect\":{\"byFieldName\":true}}"), null, out _));
        CheckTrue("forensics: absent section not invented by sanitize", () =>
            SecurityValidator.SanitizeRedaction(JsonNode.Parse("{\"enabled\":true}"))?["forensics"] is null);
    }

    // --------------------------------------------------------------
    static void TestImportValidator()
    {
        var good = JsonNode.Parse("{\"routes\":[],\"redaction\":{\"enabled\":true},\"inspection\":{\"defaultAction\":\"block\"}}");
        CheckTrue("import: valid bundle", () => ImportValidator.Validate(good, out _));
        CheckTrue("import: HasRoutes/HasSecurity", () => ImportValidator.HasRoutes(good) && ImportValidator.HasSecurity(good));

        CheckTrue("import: 'keys' rejected as secret-bearing", () =>
        {
            var no = !ImportValidator.Validate(JsonNode.Parse("{\"keys\":{\"UpstreamKey\":\"x\"}}"), out var errors);
            return no && errors.Any(e => e.Contains("could hold key values", StringComparison.OrdinalIgnoreCase));
        });

        CheckTrue("import: 'RouteKeys' rejected (case-insensitive)", () =>
        {
            var no = !ImportValidator.Validate(JsonNode.Parse("{\"routeKeys\":{}}"), out var errors);
            return no && errors.Any(e => e.Contains("could hold key values", StringComparison.OrdinalIgnoreCase));
        });

        CheckTrue("import: unsupported property", () =>
        {
            var no = !ImportValidator.Validate(JsonNode.Parse("{\"foo\":1}"), out var errors);
            return no && errors.Any(e => e.Contains("unsupported property", StringComparison.OrdinalIgnoreCase));
        });

        CheckTrue("import: routes must be array", () => !ImportValidator.Validate(JsonNode.Parse("{\"routes\":{}}"), out _));
        CheckTrue("import: redaction must be object", () => !ImportValidator.Validate(JsonNode.Parse("{\"redaction\":[]}"), out _));
        CheckTrue("import: not an object", () => !ImportValidator.Validate(JsonNode.Parse("[1,2]"), out _));
        CheckTrue("import: null bundle", () => !ImportValidator.Validate(null, out _));
    }

    // --------------------------------------------------------------
    static void TestAdminHash()
    {
        var hex = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("hello")));
        CheckTrue("hash: short = sha256 24", () => AdminHash.Short("hello") == hex[..24]);
        CheckTrue("hash: deterministic", () => AdminHash.Short("a") == AdminHash.Short("a"));
        CheckTrue("hash: different values differ", () => AdminHash.Short("a") != AdminHash.Short("b"));
        CheckTrue("hash: null -> dash", () => AdminHash.Short(null) == "-");
        CheckTrue("hash: empty -> dash", () => AdminHash.Short("") == "-");
    }

    // --------------------------------------------------------------
    static void TestAtomicWriter()
    {
        var root = TempRoot();
        var file = Path.Combine(root, "routes.json");

        var node = JsonNode.Parse("{\"Proxy\":{\"Routes\":[{\"name\":\"a\",\"prefix\":\"/a\"}],\"unknownProp\":{\"keep\":true}}}")!;
        AtomicJsonWriter.SaveAtomic(file, node);
        CheckTrue("writer: file exists", () => File.Exists(file));

        var bytes = File.ReadAllBytes(file);
        CheckTrue("writer: UTF-8 without BOM", () => bytes.Length >= 1 && bytes[0] != 0xEF);
        CheckTrue("writer: tmp cleaned up", () => !File.Exists(file + ".tmp"));

        var loaded = AtomicJsonWriter.Load(file);
        CheckTrue("writer: roundtrip", () => loaded is JsonObject o && o["Proxy"] is JsonObject p && p["Routes"] is JsonArray && p["unknownProp"] is JsonObject);

        // Patching preserves unknown properties (source of truth stays intact).
        loaded!["Proxy"]!["Routes"] = JsonNode.Parse("[]");
        AtomicJsonWriter.SaveAtomic(file, loaded);
        var reloaded = AtomicJsonWriter.Load(file);
        CheckTrue("writer: unknown props preserved on patch", () => reloaded is JsonObject o2 && o2["Proxy"]!["unknownProp"]!["keep"]!.GetValue<bool>() == true);

        // Comments/trailing commas tolerated on read.
        File.WriteAllText(file, "{\"Proxy\":{\"Routes\":[]},/*c*/}");
        CheckTrue("writer: comments tolerated", () => AtomicJsonWriter.Load(file) is JsonObject);

        CheckTrue("writer: missing file -> null", () => AtomicJsonWriter.Load(Path.Combine(root, "nope.json")) is null);

        // Error path: a failed save must also clean its .tmp (no residue after errors).
        CheckTrue("writer: error path cleans tmp", () =>
        {
            var blocker = Path.Combine(root, "blocked.json");
            Directory.CreateDirectory(blocker);
            try
            {
                try
                {
                    AtomicJsonWriter.SaveAtomic(blocker, JsonNode.Parse("{}")!);
                }
                catch
                {
                    // Expected: the destination is a directory, Replace/Move cannot win.
                }

                return !File.Exists(blocker + ".tmp");
            }
            finally
            {
                Directory.Delete(blocker, recursive: true);
            }
        });
    }

    // --------------------------------------------------------------
    static void TestConfigBackup()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var target = Path.Combine(root, "routes.json");

        File.WriteAllText(target, "{\"v\":\"alpha\"}");
        backups.Backup(root, "routes.json");
        CheckTrue("backup: created", () => Directory.Exists(paths.BackupDir) && Directory.GetFiles(paths.BackupDir, "routes.json.*.bak").Length == 1);
        CheckTrue("backup: latest exists", () => backups.LatestBackup(root, "routes.json") is not null);

        // Restore overwrites the live file with the backup content.
        File.WriteAllText(target, "{\"v\":\"beta\"}");
        backups.Restore(root, "routes.json", backups.LatestBackup(root, "routes.json")!);
        CheckTrue("backup: restore", () => File.ReadAllText(target).Contains("\"alpha\"", StringComparison.Ordinal));

        // Retention: max 5 backups per file name, newest stays.
        for (var i = 0; i < 7; i++)
        {
            File.WriteAllText(target, $"{{\"v\":\"v{i}\"}}");
            backups.Backup(root, "routes.json");
            Thread.Sleep(3); // distinct millisecond timestamps
        }

        var remaining = Directory.GetFiles(paths.BackupDir, "routes.json.*.bak");
        CheckTrue("backup: retention caps at 5", () => remaining.Length == 5);
        var latest = backups.LatestBackup(root, "routes.json")!;
        CheckTrue("backup: latest is newest", () => File.ReadAllText(latest).Contains("\"v6\"", StringComparison.Ordinal));

        // Backup of a non-existent file is skipped.
        CheckTrue("backup: missing file skipped", () => backups.Backup(root, "nope.json").Count == 0);
    }

    // --------------------------------------------------------------
    static void TestReloadConfirmer()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var confirmer = new ReloadConfirmer(backups);
        var target = Path.Combine(root, "routes.json");
        static bool Shape(JsonNode n) => n is JsonObject o && (o["Proxy"] is null || o["Proxy"] is JsonObject);

        // Valid file -> true, untouched.
        File.WriteAllText(target, "{\"Proxy\":{\"Routes\":[]}}");
        CheckTrue("confirm: valid -> true", () => confirmer.Confirm(root, "routes.json", Shape));
        CheckTrue("confirm: valid file untouched", () => File.ReadAllText(target).Contains("\"Routes\"", StringComparison.Ordinal));

        // Corrupt JSON with a backup -> false and the file is restored.
        File.WriteAllText(target, "{\"Proxy\":{\"Routes\":[]}}");
        backups.Backup(root, "routes.json");
        File.WriteAllText(target, "{this is not json");
        CheckTrue("confirm: corrupt -> false + restored", () =>
        {
            var no = !confirmer.Confirm(root, "routes.json", Shape);
            return no && File.ReadAllText(target).Contains("\"Routes\"", StringComparison.Ordinal);
        });

        // Valid JSON but wrong shape -> false + restored.
        File.WriteAllText(target, "{\"Proxy\":{\"Routes\":[]}}");
        backups.Backup(root, "routes.json");
        File.WriteAllText(target, "[1,2,3]");
        CheckTrue("confirm: wrong shape -> false + restored", () =>
        {
            var no = !confirmer.Confirm(root, "routes.json", Shape);
            return no && File.ReadAllText(target).Contains("\"Routes\"", StringComparison.Ordinal);
        });

        // Corrupt without backup -> false, file left as-is (no crash).
        var lonely = Path.Combine(root, "redaction.json");
        File.WriteAllText(lonely, "{oops");
        CheckTrue("confirm: no backup -> false, no crash", () => !confirmer.Confirm(root, "redaction.json", Shape));

        // ConfirmDetailed reports whether a restore actually happened.
        File.WriteAllText(target, "{\"Proxy\":{\"Routes\":[]}}");
        backups.Backup(root, "routes.json");
        File.WriteAllText(target, "[9,9,9]");
        var outcome = confirmer.ConfirmDetailed(root, "routes.json", Shape);
        CheckTrue("confirm: detailed reports restore", () => !outcome.Valid && outcome.Restored
            && File.ReadAllText(target).Contains("\"Routes\"", StringComparison.Ordinal));

        File.WriteAllText(lonely, "{oops");
        var noBackup = confirmer.ConfirmDetailed(root, "redaction.json", Shape);
        CheckTrue("confirm: detailed reports no backup", () => !noBackup.Valid && !noBackup.Restored);
    }

    // --------------------------------------------------------------
    static void TestKeyMetaStore()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var store = new KeyMetaStore(paths);

        CheckTrue("meta: empty store", () => store.LoadAll().Count == 0 && store.Get("x") is null);

        store.Save(new Dictionary<string, KeyMeta>(StringComparer.Ordinal)
        {
            ["openai-main"] = new KeyMeta("ops", "production upstream"),
            ["default"] = new KeyMeta("", ""),
        });

        var all = store.LoadAll();
        CheckTrue("meta: roundtrip", () => all.Count == 2
            && all["openai-main"].Owner == "ops"
            && all["openai-main"].Purpose == "production upstream");
        CheckTrue("meta: get single", () => store.Get("openai-main") is { } m && m.Owner == "ops");
        CheckTrue("meta: file shape valid", () => KeyMetaStore.LooksValid(AtomicJsonWriter.Load(paths.KeyMetaPath)));
        CheckTrue("meta: missing file shape invalid", () => !KeyMetaStore.LooksValid(null));
    }

    // --------------------------------------------------------------
    static void TestAuditLog()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var audit = new AuditLog(paths);

        audit.Append("key.secret.set", "Server #ref-a", "ok", AdminHash.Short("admin-key"));
        audit.Append("routes.apply", "routes.json", "restored", "-");

        CheckTrue("audit: file created", () => File.Exists(paths.AuditLogPath));
        var bytes = File.ReadAllBytes(paths.AuditLogPath);
        CheckTrue("audit: UTF-8 without BOM", () => bytes.Length > 0 && bytes[0] != 0xEF);

        var lines = File.ReadAllLines(paths.AuditLogPath).Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
        CheckTrue("audit: two lines", () => lines.Count == 2);
        CheckTrue("audit: JSONL parseable", () => lines.All(l =>
        {
            try { _ = JsonDocument.Parse(l); return true; }
            catch (JsonException) { return false; }
        }));
        CheckTrue("audit: fields present", () =>
        {
            using var doc = JsonDocument.Parse(lines[0]);
            var root = doc.RootElement;
            return root.TryGetProperty("ts", out _)
                && root.TryGetProperty("action", out var a) && a.GetString() == "key.secret.set"
                && root.TryGetProperty("target", out _)
                && root.TryGetProperty("result", out var r) && r.GetString() == "ok"
                && root.TryGetProperty("actor", out var who) && who.GetString() == AdminHash.Short("admin-key");
        });
    }

    // --------------------------------------------------------------
    static void TestDashboardPaths()
    {
        var root = TempRoot();
        var deployBase = Path.Combine(root, "deploy");
        var deployCfg = Path.Combine(deployBase, "config");
        Directory.CreateDirectory(deployCfg);

        // Deploy layout: config/ subfolder -> data sits next to it.
        CheckTrue("paths: deploy data next to config", () => DashboardPaths.ResolveDataDir(deployCfg, deployBase) == Path.Combine(deployBase, "data"));

        // Dev layout: config == base -> data = base\data.
        CheckTrue("paths: dev data under base", () => DashboardPaths.ResolveDataDir(root, root) == Path.Combine(root, "data"));
    }

    // --------------------------------------------------------------
    static void TestServicePipeline()
    {
        var adminKey = "admin-primary-key";

        // --- ApplyRoutes: success writes routes.json + audit entry. ---
        var baseOptions = NewOptions();
        var (svc, root, cfg) = MakeService(baseOptions);
        var routes = new List<RouteDraft>
        {
            new("openai", "/openai", "https://api.openai.com", "openai-main"),
            new("default", "", "https://api.airouter.ch", ""),
        };

        var applied = svc.ApplyRoutes(routes);
        CheckTrue("svc: routes applied ok", () => applied.Ok && !applied.Restored);
        CheckTrue("svc: routes ok message", () => applied.Message.Contains("2 routes", StringComparison.Ordinal));

        var routesFile = Path.Combine(cfg, "routes.json");
        CheckTrue("svc: routes.json written", () =>
            AtomicJsonWriter.Load(routesFile) is JsonObject o
            && o["Proxy"] is JsonObject p
            && p["Routes"] is JsonArray arr
            && arr.Count == 2
            && arr[0]!["name"]!.GetValue<string>() == "openai");

        CheckTrue("svc: routes audit entry", () => File.ReadAllText(Path.Combine(cfg, "data", "audit.log")).Contains("routes.apply", StringComparison.Ordinal));

        // --- ApplyRoutes: validation error writes nothing. ---
        var (svc2, root2, cfg2) = MakeService(NewOptions());
        var dupRoutes = new List<RouteDraft>
        {
            new("same", "/a", "https://api.example.com", ""),
            new("same", "/b", "https://api.example.com", ""),
        };
        var invalid = svc2.ApplyRoutes(dupRoutes);
        CheckTrue("svc: invalid routes rejected", () => !invalid.Ok && invalid.ErrorType == AdminResult.TypeValidation);
        CheckTrue("svc: invalid routes wrote nothing", () => !File.Exists(Path.Combine(cfg2, "routes.json")));

        // --- ApplyRoutes: inactive keyRef surfaces as a warning. ---
        var opts = NewOptions();
        opts.RouteKeys = new Dictionary<string, string>(StringComparer.Ordinal) { ["declared-empty"] = "" };
        var (svc3, _, cfg3) = MakeService(opts);
        var warnRoutes = new List<RouteDraft> { new("x", "/x", "https://api.example.com", "declared-empty") };
        var warned = svc3.ApplyRoutes(warnRoutes);
        CheckTrue("svc: inactive keyRef warning", () => warned.Ok && warned.Warnings is { Length: > 0 }
            && warned.Warnings[0].Contains("inactive until the key is set", StringComparison.OrdinalIgnoreCase));
        _ = cfg3;

        // --- ApplyRoutes: undeclared keyRef (B1) is saved as an inactive route, not rejected.
        // The startup validation only warns, so the save must not be blocked by a keyRef the
        // operator plans to declare next (Add keyRef -> Add route -> Save order). ---
        var (svcUndeclared, _, cfgUndeclared) = MakeService(NewOptions()); // no OPENROUTER in RouteKeys
        var undeclaredRoutes = new List<RouteDraft>
        {
            new("openrouter", "/openrouter", "https://openrouter.ai/api", "OPENROUTER"),
            new("default", "", "https://api.airouter.ch", ""),
        };
        var savedUndeclared = svcUndeclared.ApplyRoutes(undeclaredRoutes);
        CheckTrue("svc: undeclared keyRef saved ok (not blocked)", () => savedUndeclared.Ok);
        CheckTrue("svc: undeclared keyRef warns inactive", () => savedUndeclared.Warnings is { Length: > 0 }
            && savedUndeclared.Warnings.Any(w => w.Contains("inactive", StringComparison.OrdinalIgnoreCase)
                && w.Contains("declared in the Keys panel", StringComparison.Ordinal)));
        CheckTrue("svc: undeclared keyRef route persisted (inactive)", () =>
            AtomicJsonWriter.Load(Path.Combine(cfgUndeclared, "routes.json")) is JsonObject uo
            && uo["Proxy"] is JsonObject up
            && up["Routes"] is JsonArray uarr
            && uarr.Any(r => r is JsonObject ro
                && ro["name"]!.GetValue<string>() == "openrouter"
                && ro["keyRef"]!.GetValue<string>() == "OPENROUTER"));

        // --- SetRouteKeySecret: writes into server config. ---
        var secret = "sk-SuperSecret123";
        var set = svc.SetRouteKeySecret("openai-main", secret, adminKey);
        CheckTrue("svc: secret set ok", () => set.Ok);
        CheckTrue("svc: secret stored in server config", () =>
            AtomicJsonWriter.Load(Path.Combine(root, "appsettings.Server.json")) is JsonObject so
            && so["Proxy"] is JsonObject sp
            && sp["RouteKeys"] is JsonObject rk
            && rk["openai-main"]!.GetValue<string>() == secret);

        // --- DeleteRouteKey: refused while in use. ---
        var del = svc.DeleteRouteKey("openai-main", adminKey);
        CheckTrue("svc: delete refused while in use", () => !del.Ok && del.ErrorType == AdminResult.TypeConflict);

        // --- UpdateKeyMeta: saved. ---
        var meta = svc.UpdateKeyMeta("openai-main", new KeyMeta("ops", "prod"), adminKey);
        CheckTrue("svc: meta saved", () => meta.Ok);
        CheckTrue("svc: meta persisted", () => File.ReadAllText(Path.Combine(root, "data", "key-meta.json")).Contains("\"ops\"", StringComparison.Ordinal));

        // --- Local keys: add (empty live list), then remove by fingerprint (seeded live list). ---
        var (svc4, root4, _) = MakeService(NewOptions());
        var added = svc4.AddLocalKey("extra-key-1", adminKey);
        CheckTrue("svc: local key added", () => added.Ok && added.Message.Contains("1 extra", StringComparison.Ordinal));
        var file4 = Path.Combine(root4, "appsettings.Server.json");
        CheckTrue("svc: local key persisted", () =>
            AtomicJsonWriter.Load(file4) is JsonObject o4
            && o4["Proxy"] is JsonObject p4
            && p4["Keys"] is JsonObject k4
            && k4["LocalKeys"] is JsonArray la
            && la.Count == 1
            && la[0]!.GetValue<string>() == "extra-key-1");

        var optsL = NewOptions();
        optsL.Keys.LocalKeys = new List<string> { "extra-key-1" };
        var (svcR, rootR, _) = MakeService(optsL);
        var removed = svcR.RemoveLocalKeyByHash(AdminHash.Short("extra-key-1"), adminKey);
        CheckTrue("svc: local key removed by fingerprint", () => removed.Ok);
        CheckTrue("svc: local key removal persisted", () =>
            AtomicJsonWriter.Load(Path.Combine(rootR, "appsettings.Server.json")) is JsonObject oR
            && oR["Proxy"]!["Keys"]!["LocalKeys"] is JsonArray rLa
            && rLa.Count == 0);

        // --- SetLocalKeyLabel: saves, validates, clears and is removed with its key. ---
        var optsLab = NewOptions();
        optsLab.Keys.LocalKeys = new List<string> { "extra-key-lab-1" };
        var (svcLab, rootLab, _) = MakeService(optsLab);
        var hash1 = AdminHash.Short("extra-key-lab-1");
        var lab = svcLab.SetLocalKeyLabel(hash1, "engenheiro 1", adminKey);
        CheckTrue("svc: local key label saved", () => lab.Ok);
        CheckTrue("svc: local key label persisted", () =>
            AtomicJsonWriter.Load(Path.Combine(rootLab, "data", "key-meta.json")) is JsonObject okm
            && okm["localKeys"] is JsonObject lkM
            && lkM[hash1] is JsonObject lkE
            && lkE["label"]!.GetValue<string>() == "engenheiro 1");

        var badHashLab = svcLab.SetLocalKeyLabel("DEADBEEF00", "nobody", adminKey);
        CheckTrue("svc: local key label unknown hash rejected", () => !badHashLab.Ok && badHashLab.ErrorType == AdminResult.TypeNotFound);

        var clearLab = svcLab.SetLocalKeyLabel(hash1, "   ", adminKey);
        CheckTrue("svc: clearing label ok", () => clearLab.Ok);
        CheckTrue("svc: clearing label removes it from the store", () =>
            !(AtomicJsonWriter.Load(Path.Combine(rootLab, "data", "key-meta.json")) is JsonObject ckm
              && ckm["localKeys"] is JsonObject clkM
              && clkM[hash1] is not null));

        var relab = svcLab.SetLocalKeyLabel(hash1, "portatil joao", adminKey);
        CheckTrue("svc: relabel ok", () => relab.Ok);
        var rmLab = svcLab.RemoveLocalKeyByHash(hash1, adminKey);
        CheckTrue("svc: remove labelled key ok", () => rmLab.Ok);
        CheckTrue("svc: label removed together with the key", () =>
            !(AtomicJsonWriter.Load(Path.Combine(rootLab, "data", "key-meta.json")) is JsonObject rkm
              && rkm["localKeys"] is JsonObject rlkM
              && rlkM[hash1] is not null));

        // --- SetUpstreamKey. ---
        var (svc5, root5, _) = MakeService(NewOptions());
        var upstream = svc5.SetUpstreamKey("sk-upstream-live-123", adminKey);
        CheckTrue("svc: upstream key set", () => upstream.Ok);
        CheckTrue("svc: upstream persisted", () =>
            AtomicJsonWriter.Load(Path.Combine(root5, "appsettings.Server.json")) is JsonObject o5
            && o5["Proxy"]!["Keys"]!["UpstreamKey"]!.GetValue<string>() == "sk-upstream-live-123");

        // --- ApplySecurity. ---
        var (svc6, root6, _) = MakeService(NewOptions());
        var red = JsonNode.Parse("{\"enabled\":false,\"detect\":{\"byLongStrings\":false}}")!;
        var insp = JsonNode.Parse("{\"enabled\":true,\"defaultAction\":\"block\",\"invalidJson\":\"warn\"}")!;
        var sec = svc6.ApplySecurity(red, insp);
        CheckTrue("svc: security applied", () => sec.Ok && !sec.Restored);
        CheckTrue("svc: redaction.json written", () =>
            AtomicJsonWriter.Load(Path.Combine(root6, "redaction.json")) is JsonObject o6
            && o6["Proxy"]!["Redaction"]!["enabled"]!.GetValue<bool>() == false);

        // --- Export: no secrets, correct shape. ---
        var exp = svc.Export();
        CheckTrue("svc: export ok with data", () => exp.Ok && exp.Data is not null);
        var json = exp.Data!.ToJsonString();
        CheckTrue("svc: export keeps keyRef names", () => json.Contains("\"openai-main\"", StringComparison.Ordinal));
        CheckTrue("svc: export has sections", () => json.Contains("\"routes\"", StringComparison.Ordinal) && json.Contains("\"redaction\"", StringComparison.Ordinal));
        CheckTrue("svc: export has no secret values", () => !json.Contains(secret, StringComparison.Ordinal)
            && !json.Contains("routeKeys", StringComparison.OrdinalIgnoreCase)
            && !json.Contains("upstreamKey", StringComparison.OrdinalIgnoreCase));

        // --- ValidateImport roundtrip of our own export. ---
        var check = svc.ValidateImport(exp.Data!);
        CheckTrue("svc: own export validates", () => check.Ok);
        CheckTrue("svc: own export has no warnings", () => check.Warnings is null or { Length: 0 });

        // --- Import applies routes + security. ---
        var (svc7, root7, cfg7) = MakeService(NewOptions());
        var bundle = JsonNode.Parse(
            "{\"routes\":[{\"name\":\"imp\",\"prefix\":\"/imp\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]," +
            "\"redaction\":{\"enabled\":true},\"inspection\":{\"defaultAction\":\"pass\",\"invalidJson\":\"warn\"}}")!;
        var imp = svc7.Import(bundle, adminKey);
        CheckTrue("svc: import applied", () => imp.Ok && imp.Message.Contains("routes", StringComparison.Ordinal));
        CheckTrue("svc: import wrote routes", () =>
            AtomicJsonWriter.Load(Path.Combine(cfg7, "routes.json")) is JsonObject i1 && i1["Proxy"]!["Routes"] is JsonArray ia
            && ia.Count == 1 && ia[0]!["name"]!.GetValue<string>() == "imp");
        CheckTrue("svc: import wrote redaction", () =>
            AtomicJsonWriter.Load(Path.Combine(root7, "redaction.json")) is JsonObject i2 && i2["Proxy"]!["Redaction"]!["enabled"]!.GetValue<bool>() == true);

        // --- ReloadConfirm on a clean temp layout -> ok. ---
        var (svc8, _, cfg8) = MakeService(NewOptions());
        // seed valid files
        File.WriteAllText(Path.Combine(cfg8, "routes.json"), "{\"Proxy\":{\"Routes\":[]}}");
        File.WriteAllText(Path.Combine(cfg8, "redaction.json"), "{\"Proxy\":{\"Redaction\":{\"enabled\":true},\"Inspection\":{\"defaultAction\":\"block\"}}}");
        var rc = svc8.ReloadConfirm();
        CheckTrue("svc: reload confirm ok", () => rc.Ok);

        CheckTrue("svc: missing auth on Import rejected", () =>
        {
            var (s9, _, _) = MakeService(NewOptions());
            var r = s9.Import(JsonNode.Parse("{\"routes\":[]}")!, null);
            return !r.Ok && r.ErrorType == AdminResult.TypeAuthentication;
        });
        _ = root2;
    }

    // --------------------------------------------------------------
    static void TestSecretsNeverLeak()
    {
        var adminKey = "admin-primary-key";
        const string secretA = "sk-topsecret-AAAA-1111";
        const string secretB = "ghp_topsecret-2222";

        var (svc, root, _) = MakeService(NewOptions());

        // Success paths: the messages never echo the just-written value.
        var okA = svc.SetRouteKeySecret("ref-a", secretA, adminKey);
        CheckTrue("leak: set-secret message never contains value", () => okA.Ok && !SafeText(okA).Contains(secretA, StringComparison.Ordinal));

        var okB = svc.SetUpstreamKey(secretB, adminKey);
        CheckTrue("leak: upstream message never contains value", () => okB.Ok && !SafeText(okB).Contains(secretB, StringComparison.Ordinal));

        var okC = svc.AddLocalKey("local-topsecret-333", adminKey);
        CheckTrue("leak: add-local message never contains value", () => okC.Ok && !SafeText(okC).Contains("local-topsecret-333", StringComparison.Ordinal));

        // Failure paths: validation/auth errors never echo the value either.
        var badRef = svc.SetRouteKeySecret("ref with space", secretA, adminKey);
        CheckTrue("leak: invalid-ref errors hide value", () => !badRef.Ok && !SafeText(badRef).Contains(secretA, StringComparison.Ordinal));

        var badAuth = svc.SetRouteKeySecret("ref-a", secretB, "wrong-key");
        CheckTrue("leak: auth error hides value", () => !badAuth.Ok && !SafeText(badAuth).Contains(secretB, StringComparison.Ordinal));

        var dupOpts = NewOptions();
        dupOpts.Keys.LocalKeys = new List<string> { "local-topsecret-333" };
        var (svcDup, _, _) = MakeService(dupOpts);
        var dupLocal = svcDup.AddLocalKey("local-topsecret-333", adminKey);
        CheckTrue("leak: conflict error hides value", () => !dupLocal.Ok && dupLocal.ErrorType == AdminResult.TypeConflict
            && !SafeText(dupLocal).Contains("local-topsecret-333", StringComparison.Ordinal));

        // Export never contains values (even when configured).
        var exp = svc.Export();
        CheckTrue("leak: export hides configured secrets", () => exp.Ok && exp.Data is not null
            && !exp.Data!.ToJsonString().Contains("topsecret", StringComparison.OrdinalIgnoreCase));

        // Import of a bundle smuggling RouteKeys is refused with a clear generic message.
        var smuggling = JsonNode.Parse("{\"routes\":[],\"RouteKeys\":{\"ref-a\":\"sk-smuggled-999\"}}")!;
        var rejected = svc.ValidateImport(smuggling);
        CheckTrue("leak: smuggling bundle rejected", () => !rejected.Ok
            && !SafeText(rejected).Contains("sk-smuggled-999", StringComparison.Ordinal)
            && SafeText(rejected).Contains("could hold key values", StringComparison.OrdinalIgnoreCase));

        // The audit log never contains any of the values that passed through the service.
        var auditText = File.ReadAllText(Path.Combine(root, "data", "audit.log"));
        CheckTrue("leak: audit log clean", () => !auditText.Contains("topsecret", StringComparison.OrdinalIgnoreCase)
            && !auditText.Contains("sk-", StringComparison.Ordinal));
    }

    // --------------------------------------------------------------
    // Review fixes: item 1 - import rollback must only restore files this
    // operation actually wrote (security-only import failing its confirm must
    // leave routes.json untouched).
    // --------------------------------------------------------------
    static void TestImportRollbackScope()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var failing = new FailingConfirmer(backups);
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            failing,
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var routesPath = Path.Combine(root, "routes.json");
        const string originalRoutes = "{\"Proxy\":{\"Routes\":[{\"name\":\"keep-me\",\"prefix\":\"/keep\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]}}";
        File.WriteAllText(routesPath, originalRoutes);
        var routesHash = SHA256.HashData(File.ReadAllBytes(routesPath));

        var redPath = Path.Combine(root, "redaction.json");
        const string originalRed = "{\"Proxy\":{\"Redaction\":{\"enabled\":true},\"Inspection\":{\"defaultAction\":\"block\"}}}";
        File.WriteAllText(redPath, originalRed);
        backups.Backup(root, "redaction.json");

        // Security-only import; the redaction confirm fails (fake confirmer).
        var bundle = JsonNode.Parse("{\"redaction\":{\"enabled\":false}}")!;
        var result = svc.Import(bundle, adminKey);

        CheckTrue("rollback: import with failing redaction confirm reports failure+restored",
            () => !result.Ok && result.Restored && result.Message.Contains("restored", StringComparison.OrdinalIgnoreCase));
        CheckTrue("rollback: routes.json byte-identical (never touched)",
            () => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(routesPath))) == Convert.ToHexString(routesHash));
        CheckTrue("rollback: routes.json confirm never requested",
            () => !failing.Confirmed.Contains("routes.json"));
        CheckTrue("rollback: redaction restored to pre-import backup",
            () => File.ReadAllText(redPath) == originalRed);
        CheckTrue("rollback: only redaction confirm was attempted",
            () => failing.Confirmed.Count == 1 && failing.Confirmed[0] == "redaction.json");
    }

    // --------------------------------------------------------------
    // Review fixes: item 2 - concurrent writes through the singleton service
    // are serialized by the internal write lock: final file valid, no .tmp
    // residue, complete audit trail.
    // --------------------------------------------------------------
    static void TestConcurrentWrites()
    {
        const int n = 12;
        var (svc, root, cfg) = MakeService(NewOptions());
        var failures = new List<string>();

        Parallel.For(0, n, i =>
        {
            try
            {
                var drafts = new List<RouteDraft> { new($"r{i}", $"/p{i}", "https://api.example.com", "") };
                var r = svc.ApplyRoutes(drafts);
                if (!r.Ok)
                {
                    lock (failures) failures.Add("ApplyRoutes failed: " + r.Message);
                }
            }
            catch (Exception ex)
            {
                lock (failures) failures.Add("ApplyRoutes threw: " + ex.Message);
            }
        });

        CheckTrue("concurrent: no failures", () => failures.Count == 0);
        CheckTrue("concurrent: final routes.json valid",
            () => AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject o
                && o["Proxy"] is JsonObject p && p["Routes"] is JsonArray a && a.Count == 1);
        CheckTrue("concurrent: no .tmp files left", () => Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories).Length == 0);

        var lines = File.ReadAllLines(Path.Combine(root, "data", "audit.log"))
            .Where(l => !string.IsNullOrWhiteSpace(l)).ToList();
        CheckTrue("concurrent: one audit entry per write", () => lines.Count == n);
    }

    // --------------------------------------------------------------
    // Review fixes: item 3 - ApplySecurity with only one section must leave
    // the other section (and RateLimit) intact.
    // --------------------------------------------------------------
    static void TestApplySecurityNullSections()
    {
        var (svc, root, _) = MakeService(NewOptions());
        var redPath = Path.Combine(root, "redaction.json");
        const string initial = "{\"Proxy\":{\"Redaction\":{\"enabled\":true},\"Inspection\":{\"defaultAction\":\"block\",\"invalidJson\":\"warn\"},\"RateLimit\":{\"enabled\":true}}}";
        File.WriteAllText(redPath, initial);

        // Only redaction supplied -> Inspection + RateLimit survive.
        var redOnly = JsonNode.Parse("{\"enabled\":false,\"detect\":{\"byLongStrings\":false}}")!;
        var r1 = svc.ApplySecurity(redOnly, null);
        CheckTrue("security: redaction-only ok", () => r1.Ok);

        var node1 = AtomicJsonWriter.Load(redPath)!;
        CheckTrue("security: inspection intact", () => node1["Proxy"]!["Inspection"]!["defaultAction"]!.GetValue<string>() == "block");
        CheckTrue("security: rateLimit intact", () => node1["Proxy"]!["RateLimit"]!["enabled"]!.GetValue<bool>() == true);
        CheckTrue("security: redaction updated", () => node1["Proxy"]!["Redaction"]!["enabled"]!.GetValue<bool>() == false);

        // Only inspection supplied -> Redaction survives.
        var inspOnly = JsonNode.Parse("{\"defaultAction\":\"pass\"}")!;
        var r2 = svc.ApplySecurity(null, inspOnly);
        CheckTrue("security: inspection-only ok", () => r2.Ok);

        var node2 = AtomicJsonWriter.Load(redPath)!;
        CheckTrue("security: redaction intact", () => node2["Proxy"]!["Redaction"]!["detect"]!["byLongStrings"]!.GetValue<bool>() == false);
        CheckTrue("security: inspection updated", () => node2["Proxy"]!["Inspection"]!["defaultAction"]!.GetValue<string>() == "pass");
        CheckTrue("security: rateLimit still intact", () => node2["Proxy"]!["RateLimit"]!["enabled"]!.GetValue<bool>() == true);
    }

    // --------------------------------------------------------------
    // Review fixes: item 4 - ReloadConfirm must signal a real restore
    // (Restored==true + file content = backup) instead of always claiming
    // "No backup was available".
    // --------------------------------------------------------------
    static void TestReloadConfirmRestoreSignaling()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var redPath = Path.Combine(root, "redaction.json");
        const string good = "{\"Proxy\":{\"Redaction\":{\"enabled\":true},\"Inspection\":{\"defaultAction\":\"block\"}}}";
        File.WriteAllText(redPath, good);
        backups.Backup(root, "redaction.json");
        File.WriteAllText(redPath, "{corrupt json");

        var result = svc.ReloadConfirm();
        CheckTrue("reload: failed check reports restore", () => !result.Ok && result.Restored);
        CheckTrue("reload: message mentions the restore", () => result.Message.Contains("restored from backup", StringComparison.OrdinalIgnoreCase));
        CheckTrue("reload: file restored to the backup content", () => File.ReadAllText(redPath) == good);
        CheckTrue("reload: problem listed", () => result.Errors is { Length: > 0 } && result.Errors[0] == "redaction.json");
    }

    // --------------------------------------------------------------
    // Review fixes: item 5 - EnsureRouteKeyRef creates an empty RouteKeys
    // entry (fresh-install dead-end), is a no-op when present, rejects
    // invalid refs, and the declared-but-empty ref flows into route
    // validation as an "inactive" warning (dropdown scenario).
    // --------------------------------------------------------------
    static void TestEnsureRouteKeyRef()
    {
        var adminKey = "admin-primary-key";
        var (svc, root, _) = MakeService(NewOptions());

        var created = svc.EnsureRouteKeyRef("BRAND-NEW", adminKey);
        CheckTrue("keyref: create ok", () => created.Ok && created.Message.Contains("no secret yet", StringComparison.OrdinalIgnoreCase));
        var node = AtomicJsonWriter.Load(Path.Combine(root, "appsettings.Server.json"))!;
        CheckTrue("keyref: empty entry written", () => node["Proxy"]!["RouteKeys"]!["BRAND-NEW"]!.GetValue<string>() == string.Empty);

        // Existing ref -> no-op (no duplicate, no backup churn).
        var again = svc.EnsureRouteKeyRef("BRAND-NEW", adminKey);
        CheckTrue("keyref: existing ref is a no-op", () => again.Ok && again.Message.Contains("already exists", StringComparison.OrdinalIgnoreCase));
        var node2 = AtomicJsonWriter.Load(Path.Combine(root, "appsettings.Server.json"))!;
        CheckTrue("keyref: no duplicate entries", () => node2["Proxy"]!["RouteKeys"] is JsonObject rk && rk.Count == 1);

        // Invalid ref -> validation error.
        var bad = svc.EnsureRouteKeyRef("bad ref!", adminKey);
        CheckTrue("keyref: invalid ref rejected", () => !bad.Ok && bad.ErrorType == AdminResult.TypeValidation);

        // Sensitive file -> admin key required.
        var noAuth = svc.EnsureRouteKeyRef("ANOTHER", null);
        CheckTrue("keyref: admin key required", () => !noAuth.Ok && noAuth.ErrorType == AdminResult.TypeAuthentication);

        // Declared-but-empty ref: a route using it validates with an "inactive"
        // warning (the dropdown lists it, the route waits for the secret).
        var opts = NewOptions();
        opts.RouteKeys = new Dictionary<string, string>(StringComparer.Ordinal) { ["BRAND-NEW"] = string.Empty };
        var (svc2, _, _) = MakeService(opts);
        var drafts = new List<RouteDraft> { new("x", "/x", "https://api.example.com", "BRAND-NEW") };
        var r = svc2.ApplyRoutes(drafts);
        CheckTrue("keyref: route using empty ref warns inactive",
            () => r.Ok && r.Warnings is { Length: > 0 } && r.Warnings[0].Contains("inactive", StringComparison.OrdinalIgnoreCase));
    }

    // --------------------------------------------------------------
    // KeyRef dropdown catalog (Routes page): a key reference configured on the Keys
    // screen must be selectable even when no route uses it yet. Configured refs come
    // first (Ordinal), then refs only referenced by routes; never duplicated, and a
    // route-only ref is shown as not configured.
    // --------------------------------------------------------------
    static void TestRouteKeyRefCatalog()
    {
        static IReadOnlyList<RouteKeyRefSource> Sources(params (string Name, string? KeyRef)[] routes)
            => routes.Select(r => new RouteKeyRefSource(r.KeyRef, r.Name)).ToList();

        static Dictionary<string, string> Keys(params (string Name, string Value)[] keys)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (name, value) in keys)
            {
                map[name] = value;
            }

            return map;
        }

        // (a) RouteKeys only, zero routes: both refs listed with the right configured state.
        var configuredOnly = RouteKeyRefCatalog.Build(
            Sources(),
            Keys(("OPENROUTER", "sk-test"), ("ANTHROPIC", string.Empty)));
        CheckTrue("route-keyrefs: configured refs listed without routes", () => configuredOnly.Count == 2
            && configuredOnly.All(k => k.UsageCount == 0 && k.Owner.Length == 0)
            && configuredOnly.Single(k => k.KeyRef == "OPENROUTER").Configured
            && !configuredOnly.Single(k => k.KeyRef == "ANTHROPIC").Configured);

        // (b) A route using a configured ref: usage counted, owner = route name, no duplicate.
        var used = RouteKeyRefCatalog.Build(
            Sources(("claude", "OPENROUTER")),
            Keys(("OPENROUTER", "sk-test")));
        CheckTrue("route-keyrefs: usage and owner from a route", () => used.Count == 1
            && used[0].KeyRef == "OPENROUTER"
            && used[0].Configured
            && used[0].UsageCount == 1
            && used[0].Owner == "claude");

        // (c) A route-only ref (unknown key) still appears, marked as not configured.
        var unknown = RouteKeyRefCatalog.Build(
            Sources(("mistral", "MISTRAL")),
            Keys(("OPENROUTER", "sk-test")));
        CheckTrue("route-keyrefs: route-only ref listed as not configured", () => unknown.Count == 2
            && unknown.Single(k => k.KeyRef == "MISTRAL") is { Configured: false, UsageCount: 1, Owner: "mistral" }
            && unknown.Single(k => k.KeyRef == "OPENROUTER") is { Configured: true, UsageCount: 0 });

        // (d) Nothing configured and no routes -> empty catalog (nulls tolerated too).
        CheckTrue("route-keyrefs: empty catalog", () =>
            RouteKeyRefCatalog.Build(Sources(), Keys()).Count == 0
            && RouteKeyRefCatalog.Build(null, null).Count == 0);

        // (e) Stable order: configured first, then Ordinal (case-sensitive: ALPHA != Alpha).
        var ordered = RouteKeyRefCatalog.Build(
            Sources(("r1", "zeta"), ("r2", "ALPHA"), ("r3", "beta")),
            Keys(("beta", "sk-b"), ("Alpha", "sk-a"), ("zeta", string.Empty)));
        CheckTrue("route-keyrefs: configured first then Ordinal", () =>
            string.Join(",", ordered.Select(k => k.KeyRef)) == "Alpha,beta,ALPHA,zeta");
        CheckTrue("route-keyrefs: case-sensitive refs are distinct", () => ordered.Count == 4
            && ordered.Count(k => string.Equals(k.KeyRef, "ALPHA", StringComparison.Ordinal)) == 1
            && ordered.Count(k => string.Equals(k.KeyRef, "Alpha", StringComparison.Ordinal)) == 1);
    }

    // --------------------------------------------------------------
    // Debounce fix: a keyRef just written to appsettings.Server.json must be
    // recognized by ApplyRoutes IMMEDIATELY (Add keyRef -> Add route -> Save),
    // without waiting for the FileSystemWatcher reload. TestOptionsMonitor is
    // immutable, so the live snapshot never sees "FRESH" - only the fix's union
    // with the freshly re-read file makes this pass.
    // --------------------------------------------------------------
    static void TestFreshKeyRefUsableBeforeWatcherReload()
    {
        var adminKey = "admin-primary-key";
        var (svc, _, cfg) = MakeService(NewOptions());

        // 1) Create the ref - writes an empty RouteKeys entry to appsettings.Server.json.
        var created = svc.EnsureRouteKeyRef("FRESH", adminKey);
        CheckTrue("debounce: fresh keyRef created", () => created.Ok);

        // 2) IMMEDIATELY save a route that uses it - no watcher delay at all.
        var drafts = new List<RouteDraft> { new("fresh-route", "/fresh", "https://api.example.com", "FRESH") };
        var applied = svc.ApplyRoutes(drafts);
        CheckTrue("debounce: route with just-written keyRef applied ok", () => applied.Ok);
        CheckTrue("debounce: no 'does not exist' error", () => !SafeText(applied).Contains("does not exist", StringComparison.OrdinalIgnoreCase));
        CheckTrue("debounce: declared-but-empty ref warns inactive",
            () => applied.Warnings is { Length: > 0 } && applied.Warnings[0].Contains("inactive", StringComparison.OrdinalIgnoreCase));
        CheckTrue("debounce: route persisted with keyRef", () =>
            AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject o
            && o["Proxy"] is JsonObject p
            && p["Routes"] is JsonArray a
            && a.Count == 1
            && a[0]!["keyRef"]!.GetValue<string>() == "FRESH");
    }

    // --------------------------------------------------------------
    // Import warns like ApplyRoutes does: an undeclared keyRef is applied (inactive)
    // and the warning must reach the caller - Import used to drop check.Warnings.
    // --------------------------------------------------------------
    static void TestImportSurfacesKeyRefWarnings()
    {
        var adminKey = "admin-primary-key";
        var (svc, _, cfg) = MakeService(NewOptions()); // OPENROUTER is not declared anywhere

        var bundle = JsonNode.Parse(
            "{\"routes\":[{\"name\":\"or\",\"prefix\":\"/or\",\"upstream\":\"https://openrouter.ai/api\",\"keyRef\":\"OPENROUTER\"}]}")!;
        var applied = svc.Import(bundle, adminKey);
        CheckTrue("import: undeclared keyRef applied ok", () => applied.Ok);
        CheckTrue("import: undeclared keyRef warning surfaced", () => applied.Warnings is { Length: > 0 }
            && applied.Warnings.Any(w => w.Contains("inactive", StringComparison.OrdinalIgnoreCase)
                && w.Contains("declared in the Keys panel", StringComparison.Ordinal)));
        CheckTrue("import: undeclared keyRef route written", () => File.Exists(Path.Combine(cfg, "routes.json")));
    }

    // --------------------------------------------------------------
    // ValidateImport must validate against the union of live and on-disk keyRefs (same as
    // ApplyRoutes). A ref written to appsettings.Server.json that the watcher has
    // not reloaded yet must not produce the "not declared" warning.
    // --------------------------------------------------------------
    static void TestValidateImportSeesDiskKeyRefs()
    {
        var (svc, root, _) = MakeService(NewOptions()); // live RouteKeys: openai-main only

        File.WriteAllText(
            Path.Combine(root, "appsettings.Server.json"),
            "{\"Proxy\":{\"RouteKeys\":{\"openai-main\":\"sk-aaaaaaaaaaaaaaaaaaaa\",\"ONDISK\":\"sk-ondisk-test\"}}}");

        var bundle = JsonNode.Parse(
            "{\"routes\":[{\"name\":\"disk\",\"prefix\":\"/disk\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"ONDISK\"}]}")!;
        var check = svc.ValidateImport(bundle);
        CheckTrue("import-val: on-disk keyRef is valid", () => check.Ok);
        CheckTrue("import-val: on-disk keyRef does not warn", () => check.Warnings is null or { Length: 0 });
    }

    // --------------------------------------------------------------
    // Review fixes: item 7 (service half) - the import pipeline writes ONLY
    // the known redaction/inspection properties; nested-smuggled fields never
    // reach redaction.json.
    // --------------------------------------------------------------
    static void TestImportSanitizesSecurity()
    {
        var adminKey = "admin-primary-key";
        var (svc, root, _) = MakeService(NewOptions());
        var bundle = JsonNode.Parse(
            "{\"redaction\":{\"enabled\":true,\"smuggled\":{\"secret\":\"x\"},\"detect\":{\"byFormats\":true,\"evil\":1}}," +
            "\"inspection\":{\"defaultAction\":\"block\",\"junk\":\"y\"}}")!;

        var r = svc.Import(bundle, adminKey);
        CheckTrue("import: sanitized bundle applied", () => r.Ok);

        var node = AtomicJsonWriter.Load(Path.Combine(root, "redaction.json"))!;
        var red = node["Proxy"]!["Redaction"]!;
        CheckTrue("import: unknown redaction prop dropped", () => red["smuggled"] is null);
        CheckTrue("import: unknown nested detect prop dropped", () => red["detect"] is JsonObject d && d["evil"] is null && d["byFormats"]!.GetValue<bool>() == true);
        CheckTrue("import: known redaction prop kept", () => red["enabled"]!.GetValue<bool>() == true);
        var insp = node["Proxy"]!["Inspection"]!;
        CheckTrue("import: unknown inspection prop dropped", () => insp["junk"] is null && insp["defaultAction"]!.GetValue<string>() == "block");
    }

    // --------------------------------------------------------------
    // Review fixes: item 8 - an empty import bundle is rejected with a clear
    // error instead of being applied as a no-op success.
    // --------------------------------------------------------------
    static void TestEmptyImportBundle()
    {
        var adminKey = "admin-primary-key";

        var (svc, root, _) = MakeService(NewOptions());
        var check = svc.ValidateImport(JsonNode.Parse("{}")!);
        CheckTrue("import: empty bundle rejected", () => !check.Ok && check.ErrorType == AdminResult.TypeValidation
            && check.Errors is { Length: > 0 } && check.Errors[0].Contains("empty import", StringComparison.OrdinalIgnoreCase));

        var (svc2, root2, _) = MakeService(NewOptions());
        var applied = svc2.Import(JsonNode.Parse("{}")!, adminKey);
        CheckTrue("import: empty bundle not applied", () => !applied.Ok
            && !File.Exists(Path.Combine(root2, "routes.json"))
            && !File.Exists(Path.Combine(root2, "redaction.json"))
            && !File.Exists(Path.Combine(root2, "appsettings.Server.json")));
        _ = root;
    }

    // --------------------------------------------------------------
    // Final review fixes: item 1 + 6 - wrong-typed security values are
    // validation errors (no GetValue throw / crash) and property lookups
    // are case-insensitive ("Enabled"/"DefaultAction" validate + apply,
    // preserving the values through the whitelist projection).
    // --------------------------------------------------------------
    static void TestSecurityWrongTypesAndCaseInsensitive()
    {
        var adminKey = "admin-primary-key";

        CheckTrue("security: allow numeric entry rejected", () =>
        {
            var no = !SecurityValidator.Validate(JsonNode.Parse("{\"allow\":[123]}"), null, out var errors);
            return no && errors.Any(e => e.Contains("must be a string", StringComparison.OrdinalIgnoreCase));
        });
        CheckTrue("security: defaultAction numeric rejected", () =>
        {
            var no = !SecurityValidator.Validate(null, JsonNode.Parse("{\"defaultAction\":123}"), out var errors);
            return no && errors.Any(e => e.Contains("must be a string", StringComparison.OrdinalIgnoreCase));
        });
        CheckTrue("security: byContentType numeric action rejected", () =>
        {
            var no = !SecurityValidator.Validate(null, JsonNode.Parse("{\"byContentType\":{\"application/json\":5}}"), out var errors);
            return no && errors.Any(e => e.Contains("must be a string", StringComparison.OrdinalIgnoreCase));
        });

        // Service level: validate AND import both reject as a validation error, nothing
        // is written and no exception escapes (previously GetValue<string> threw).
        var (svc, root, cfg) = MakeService(NewOptions());
        var bundles = new[]
        {
            JsonNode.Parse("{\"redaction\":{\"allow\":[123]}}")!,
            JsonNode.Parse("{\"inspection\":{\"defaultAction\":123}}")!,
            JsonNode.Parse("{\"inspection\":{\"byContentType\":{\"application/json\":5}}}")!,
        };
        for (var i = 0; i < bundles.Length; i++)
        {
            var check = svc.ValidateImport(bundles[i]);
            CheckTrue($"security-type: bundle {i} rejected on validate", () => !check.Ok && check.ErrorType == AdminResult.TypeValidation);
            var applied = svc.Import(bundles[i], adminKey);
            CheckTrue($"security-type: bundle {i} rejected on import", () => !applied.Ok && applied.ErrorType == AdminResult.TypeValidation);
        }

        CheckTrue("security-type: rejected imports wrote nothing", () =>
            !File.Exists(Path.Combine(cfg, "routes.json"))
            && !File.Exists(Path.Combine(cfg, "redaction.json"))
            && !File.Exists(Path.Combine(root, "appsettings.Server.json")));

        // Case-insensitivity: mixed-casing sections validate.
        CheckTrue("security: mixed-case sections validate", () => SecurityValidator.Validate(
            JsonNode.Parse("{\"Enabled\":true,\"Detect\":{\"ByFormats\":true,\"EntropyThreshold\":3.0},\"Allow\":[\"^ACME-\"]}"),
            JsonNode.Parse("{\"Enabled\":true,\"DefaultAction\":\"pass\",\"ByContentType\":{\"text/plain\":\"block\"}}"),
            out _));

        // Case-insensitivity: projection keeps the VALUES (canonical key casing).
        var red = SecurityValidator.SanitizeRedaction(JsonNode.Parse("{\"Enabled\":false,\"Detect\":{\"ByLongStrings\":false},\"Allow\":[\"^X-\"]}"));
        CheckTrue("security: mixed-case redaction projected with values", () =>
            red is JsonObject sr
            && sr["enabled"]!.GetValue<bool>() == false
            && sr["detect"] is JsonObject sd && sd["byLongStrings"]!.GetValue<bool>() == false
            && sr["allow"] is JsonArray sa && sa.Count == 1 && sa[0]!.GetValue<string>() == "^X-");

        var insp = SecurityValidator.SanitizeInspection(JsonNode.Parse("{\"Enabled\":true,\"DefaultAction\":\"inspect\",\"InvalidJson\":\"warn\"}"));
        CheckTrue("security: mixed-case inspection projected with values", () =>
            insp is JsonObject si
            && si["enabled"]!.GetValue<bool>() == true
            && si["defaultAction"]!.GetValue<string>() == "inspect"
            && si["invalidJson"]!.GetValue<string>() == "warn");

        // Case-insensitivity end-to-end through Import.
        var (svc2, root2, _) = MakeService(NewOptions());
        var mixed = JsonNode.Parse(
            "{\"redaction\":{\"Enabled\":false,\"Detect\":{\"ByFormats\":true},\"Allow\":[\"^ACME-\"]}," +
            "\"inspection\":{\"Enabled\":true,\"DefaultAction\":\"pass\",\"ByContentType\":{\"text/plain\":\"block\"}}}")!;
        var r = svc2.Import(mixed, adminKey);
        CheckTrue("security: mixed-case import applied", () => r.Ok);
        var node = AtomicJsonWriter.Load(Path.Combine(root2, "redaction.json"))!;
        CheckTrue("security: mixed-case import redaction values preserved", () =>
            node["Proxy"]!["Redaction"]!["enabled"]!.GetValue<bool>() == false
            && node["Proxy"]!["Redaction"]!["detect"]!["byFormats"]!.GetValue<bool>() == true
            && node["Proxy"]!["Redaction"]!["allow"] is JsonArray ar && ar.Count == 1 && ar[0]!.GetValue<string>() == "^ACME-");
        CheckTrue("security: mixed-case import inspection values preserved", () =>
            node["Proxy"]!["Inspection"]!["enabled"]!.GetValue<bool>() == true
            && node["Proxy"]!["Inspection"]!["defaultAction"]!.GetValue<string>() == "pass"
            && node["Proxy"]!["Inspection"]!["byContentType"]!["text/plain"]!.GetValue<string>() == "block");
    }

    // --------------------------------------------------------------
    // Final review fixes: item 3a - a combined routes+redaction import whose
    // SECOND confirm fails rolls back BOTH files, in reverse write order.
    // --------------------------------------------------------------
    static void TestImportTransactionalRollback()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new RecordingBackup(paths);
        var failing = new FailingConfirmer(backups, "redaction.json");
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            failing,
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var routesPath = Path.Combine(root, "routes.json");
        const string originalRoutes = "{\"Proxy\":{\"Routes\":[{\"name\":\"a\",\"prefix\":\"/a\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]}}";
        File.WriteAllText(routesPath, originalRoutes);

        var redPath = Path.Combine(root, "redaction.json");
        const string originalRed = "{\"Proxy\":{\"Redaction\":{\"enabled\":true},\"Inspection\":{\"defaultAction\":\"block\"}}}";
        File.WriteAllText(redPath, originalRed);

        var bundle = JsonNode.Parse(
            "{\"routes\":[{\"name\":\"b\",\"prefix\":\"/b\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]," +
            "\"redaction\":{\"enabled\":false}}")!;
        var result = svc.Import(bundle, adminKey);

        CheckTrue("tximport: confirm-fail reports failure + restored", () => !result.Ok && result.Restored
            && result.Message.Contains("restored", StringComparison.OrdinalIgnoreCase));
        CheckTrue("tximport: routes.json restored to original", () => File.ReadAllText(routesPath) == originalRoutes);
        CheckTrue("tximport: redaction.json restored to original", () => File.ReadAllText(redPath) == originalRed);
        CheckTrue("tximport: both confirms attempted in write order", () => failing.Confirmed.Count == 2
            && failing.Confirmed[0] == "routes.json" && failing.Confirmed[1] == "redaction.json");
        CheckTrue("tximport: restores happen in reverse write order", () => backups.Restored.Count == 2
            && backups.Restored[0] == "redaction.json" && backups.Restored[1] == "routes.json");
    }

    // --------------------------------------------------------------
    // Final review fixes: item 3b - when the SECOND file's SaveAtomic throws
    // (target path is a directory instead of a file), the FIRST file that was
    // already written is rolled back and the message admits it.
    // --------------------------------------------------------------
    static void TestImportSaveAtomicFailureRollsBack()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new RecordingBackup(paths);
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var routesPath = Path.Combine(root, "routes.json");
        const string originalRoutes = "{\"Proxy\":{\"Routes\":[{\"name\":\"a\",\"prefix\":\"/a\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]}}";
        File.WriteAllText(routesPath, originalRoutes);

        // redaction.json is a DIRECTORY: SaveAtomic's Replace/Move cannot win, so the
        // 2nd file's write throws after the 1st file was already applied.
        Directory.CreateDirectory(Path.Combine(root, "redaction.json"));

        var bundle = JsonNode.Parse(
            "{\"routes\":[{\"name\":\"b\",\"prefix\":\"/b\",\"upstream\":\"https://api.example.com\",\"keyRef\":\"\"}]," +
            "\"redaction\":{\"enabled\":false}}")!;
        var result = svc.Import(bundle, adminKey);

        CheckTrue("tximport-save: reports rollback honestly", () => !result.Ok
            && result.Message.Contains("rolled back", StringComparison.OrdinalIgnoreCase)
            && result.Message.Contains("no changes applied", StringComparison.OrdinalIgnoreCase));
        CheckTrue("tximport-save: signals restored", () => result.Restored);
        CheckTrue("tximport-save: first written file restored", () => File.ReadAllText(routesPath) == originalRoutes);
        CheckTrue("tximport-save: only the written file was restored", () => backups.Restored.Count == 1 && backups.Restored[0] == "routes.json");
        CheckTrue("tximport-save: no tmp residue", () => !File.Exists(routesPath + ".tmp") && !File.Exists(routesPath + ".restore.tmp"));
    }

    // --------------------------------------------------------------
    // Final review fixes: item 4 - a backup that exists but cannot be restored
    // (locked file) surfaces as RestoreFailed with an honest message, not
    // "No backup was available".
    // --------------------------------------------------------------
    static void TestReloadConfirmRestoreFailedSignaling()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var restorer = new FailingRestorer(paths);
        var confirmer = new ReloadConfirmer(restorer);
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            restorer,
            confirmer,
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var redPath = Path.Combine(root, "redaction.json");
        const string good = "{\"Proxy\":{\"Redaction\":{\"enabled\":true}}}";
        File.WriteAllText(redPath, good);
        restorer.Backup(root, "redaction.json");
        File.WriteAllText(redPath, "{corrupt json");
        static bool Shape(JsonNode n) => n is JsonObject o && o["Proxy"] is JsonObject;

        // Direct tri-state outcome: backup found, restore FAILED.
        var outcome = confirmer.ConfirmDetailed(root, "redaction.json", Shape);
        CheckTrue("reload: restore-failed tri-state", () => !outcome.Valid && !outcome.Restored && outcome.RestoreFailed);
        CheckTrue("reload: restore attempt recorded", () => restorer.Attempted.Count == 1 && restorer.Attempted[0] == "redaction.json");

        // Service level: honest message, no "No backup was available" claim.
        var result = svc.ReloadConfirm();
        CheckTrue("reload: failed check flagged", () => !result.Ok);
        CheckTrue("reload: message reports restore failure", () => result.Message.Contains("restore failed", StringComparison.OrdinalIgnoreCase)
            && result.Message.Contains("permissions", StringComparison.OrdinalIgnoreCase));
        CheckTrue("reload: message no longer claims no backup", () => !result.Message.Contains("No backup was available", StringComparison.OrdinalIgnoreCase));
        CheckTrue("reload: problem listed", () => result.Errors is { Length: > 0 } && result.Errors[0] == "redaction.json");
    }

    // --------------------------------------------------------------
    // 2.6.1: ConfigFileReader - post-save refresh straight from disk
    // (the FileSystemWatcher reload is debounced, so the live snapshot
    // is still stale right after SaveAtomic).
    // --------------------------------------------------------------
    static void TestConfigFileReader()
    {
        var root = TempRoot();

        // Pure node reader: correct list, absent Routes -> null, null proxy node -> null.
        var node = JsonNode.Parse(
            "{\"Routes\":[" +
            "{\"name\":\"a\",\"prefix\":\"/a\",\"upstream\":\"https://a.example.com\",\"keyRef\":\"KA\"}," +
            "{\"name\":\"b\",\"prefix\":\"/b\",\"upstream\":\"https://b.example.com\"}]}")!;
        var routes = ConfigFileReader.ReadRoutesFromNode(node);
        CheckTrue("disk-read: routes from node", () => routes is { Count: 2 }
            && routes[0].Name == "a" && routes[0].Prefix == "/a" && routes[0].KeyRef == "KA"
            && routes[1].Name == "b" && routes[1].KeyRef is null);
        CheckTrue("disk-read: routes node without Routes -> null", () => ConfigFileReader.ReadRoutesFromNode(JsonNode.Parse("{}")) is null);
        CheckTrue("disk-read: routes null proxy node -> null", () => ConfigFileReader.ReadRoutesFromNode(null) is null);

        // camelCase property names map through (case-insensitive deserialization).
        var mixed = JsonNode.Parse(
            "{\"Routes\":[{\"Name\":\"X\",\"Prefix\":\"/x\",\"Upstream\":\"https://x.example.com\",\"AllowedPaths\":[\"/v1/*\"],\"RequestTimeoutMs\":5000}]}")!;
        var mixedRoutes = ConfigFileReader.ReadRoutesFromNode(mixed);
        CheckTrue("disk-read: camelCase mapped (case-insensitive)", () => mixedRoutes is { Count: 1 }
            && mixedRoutes[0].Name == "X" && mixedRoutes[0].Prefix == "/x"
            && mixedRoutes[0].AllowedPaths.Count == 1 && mixedRoutes[0].AllowedPaths[0] == "/v1/*"
            && mixedRoutes[0].RequestTimeoutMs == 5000);

        // File-level routes: comments/trailing commas tolerated, corrupt -> null, missing -> null.
        File.WriteAllText(Path.Combine(root, "routes.json"),
            "{\n// route table\n\"Proxy\": {\"Routes\": [{\"name\":\"c\",\"prefix\":\"/c\",\"upstream\":\"https://c.example.com\"}]},\n}");
        CheckTrue("disk-read: routes file with comments parses", () => ConfigFileReader.ReadRoutes(root) is { Count: 1 } r && r[0].Name == "c");

        File.WriteAllText(Path.Combine(root, "routes.json"), "{not json");
        CheckTrue("disk-read: corrupt routes file -> null", () => ConfigFileReader.ReadRoutes(root) is null);

        CheckTrue("disk-read: missing routes file -> null", () => ConfigFileReader.ReadRoutes(Path.Combine(root, "empty-dir")) is null);

        // Empty route table is a VALID saved state ("route table cleared"): empty non-null.
        File.WriteAllText(Path.Combine(root, "routes.json"), "{\"Proxy\":{\"Routes\":[]}}");
        CheckTrue("disk-read: empty routes table -> empty list (valid state)",
            () => ConfigFileReader.ReadRoutes(root) is { Count: 0 });

        // ReadSecurity: only the Redaction section present -> others null; corrupt/missing -> null.
        File.WriteAllText(Path.Combine(root, "redaction.json"),
            "{\"Proxy\":{\"Redaction\":{\"enabled\":false,\"mask\":\"**\",\"detect\":{\"byLongStrings\":false}}}}");
        var sec = ConfigFileReader.ReadSecurity(root);
        CheckTrue("disk-read: security redaction only", () => sec is { Redaction: not null }
            && sec.Redaction!.Enabled == false && sec.Redaction.Mask == "**"
            && sec.Redaction.Detect.ByLongStrings == false
            && sec.Inspection is null && sec.RateLimit is null);

        File.WriteAllText(Path.Combine(root, "redaction.json"),
            "{\"Proxy\":{\"Inspection\":{\"enabled\":true,\"defaultAction\":\"pass\"},\"RateLimit\":{\"enabled\":false,\"maxRequestsPerWindow\":99}}}");
        var sec2 = ConfigFileReader.ReadSecurity(root);
        CheckTrue("disk-read: security inspection+ratelimit sections", () => sec2 is { Inspection: not null, RateLimit: not null }
            && sec2.Inspection!.Enabled == true && sec2.Inspection.DefaultAction == "pass"
            && sec2.Redaction is null
            && sec2.RateLimit!.Enabled == false && sec2.RateLimit.MaxRequestsPerWindow == 99);

        File.WriteAllText(Path.Combine(root, "redaction.json"), "{broken");
        CheckTrue("disk-read: corrupt redaction file -> null", () => ConfigFileReader.ReadSecurity(root) is null);

        CheckTrue("disk-read: missing redaction file -> null", () => ConfigFileReader.ReadSecurity(Path.Combine(root, "empty-dir")) is null);

        // ReadServerKeys: RouteKeys + Keys read. Values stay in-process; the UI only ever
        // sees PRESENCE derived from them (asserted by the ConfiguredKeys projection in the
        // merge tests below - the service-level tests corroborate the write-only contract
        // for views/messages).
        const string fake = "sk-test-abc-1234567890abcdef";
        File.WriteAllText(Path.Combine(root, "appsettings.Server.json"),
            "{\"Proxy\":{\"RouteKeys\":{\"FAKE\":\"" + fake + "\"}," +
            "\"Keys\":{\"UpstreamKey\":\"" + fake + "\",\"LocalKey\":\"local-dev\",\"LocalKeys\":[\"extra-1\"]}}}");

        var snap = ConfigFileReader.ReadServerKeys(root);
        CheckTrue("disk-read: server keys snapshot", () => snap is { Proxy: not null }
            && snap.Proxy!.RouteKeys["FAKE"] == fake
            && snap.Proxy.Keys!.UpstreamKey == fake
            && snap.Proxy.Keys.LocalKey == "local-dev"
            && snap.Proxy.Keys.LocalKeys.Count == 1);

        CheckTrue("disk-read: missing server keys -> null", () => ConfigFileReader.ReadServerKeys(Path.Combine(root, "empty-dir")) is null);

        File.WriteAllText(Path.Combine(root, "appsettings.Server.json"), "\"not-an-object\"");
        CheckTrue("disk-read: wrong-shape server keys -> null", () => ConfigFileReader.ReadServerKeys(root) is null);

        // Merge helpers: DISK-first. The file just written is the truth; the live snapshot
        // is stale right after a save (debounced watcher reload) and must never resurrect a
        // deleted ref nor overwrite a fresh value. Disk null = no appsettings.Server.json
        // (env-only config) - then the live map is returned unchanged.

        // Presence projection: the ONLY strings the UI derives from a merged RouteKeys map.
        // Key VALUES never enter it (or any view/message) - only "configured"/"not-set".
        static string ConfiguredKeys(Dictionary<string, string> merged)
            => string.Join(",", merged
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .Select(kv => kv.Key + ":" + (string.IsNullOrWhiteSpace(kv.Value) ? "not-set" : "configured")));

        const string mergeFake = "sk-secret";
        var diskRouteKeys = new Dictionary<string, string>(StringComparer.Ordinal) { ["A"] = mergeFake, ["B"] = "" };
        var staleLiveRouteKeys = new Dictionary<string, string>(StringComparer.Ordinal) { ["A"] = "", ["C"] = "env-only" };
        var mergedKeys = ConfigFileReader.MergeRouteKeys(diskRouteKeys, staleLiveRouteKeys);
        CheckTrue("merge: routeKeys disk decides presence (no gap-fill from stale live)", () => mergedKeys.Count == 2
            && mergedKeys["A"] == mergeFake && mergedKeys["B"] == "");
        CheckTrue("merge: fresh disk value wins over stale empty live (configured)",
            () => ConfiguredKeys(mergedKeys).Contains("A:configured", StringComparison.Ordinal));
        CheckTrue("merge: secret never appears in the presence projection",
            () => !ConfiguredKeys(mergedKeys).Contains(mergeFake, StringComparison.Ordinal));

        var nullMerged = ConfigFileReader.MergeRouteKeys(null, staleLiveRouteKeys);
        CheckTrue("merge: routeKeys null disk (env-only) -> live pure", () => nullMerged.Count == 2
            && nullMerged["A"] == "" && nullMerged["C"] == "env-only");
        CheckTrue("merge: routeKeys null live -> disk pure", () => ConfigFileReader.MergeRouteKeys(diskRouteKeys, null)["B"] == "");

        // Keys: per-field disk first; LocalKeys is a unit (the disk list wins even empty).
        var diskKeyOpts = new KeyOptions { UpstreamKey = "fresh", LocalKeys = new List<string>() };
        var staleLiveKeys = new KeyOptions { UpstreamKey = "", LocalKey = "lk", LocalKeys = new List<string> { "x", "y" } };
        var m1 = ConfigFileReader.MergeKeys(diskKeyOpts, staleLiveKeys);
        CheckTrue("merge: keys disk-first per field, local list as a unit", () => m1.UpstreamKey == "fresh"
            && m1.LocalKey == "lk" && m1.LocalKeys.Count == 0);

        var diskWithExtras = new KeyOptions { UpstreamKey = "disk-up", LocalKey = "disk-local", LocalKeys = new List<string> { "disk-extra" } };
        var fullLive = new KeyOptions { UpstreamKey = "live-up", LocalKey = "live-local", LocalKeys = new List<string> { "live-extra" } };
        var m2 = ConfigFileReader.MergeKeys(diskWithExtras, fullLive);
        CheckTrue("merge: keys disk list wins even when live has extras", () => m2.UpstreamKey == "disk-up"
            && m2.LocalKey == "disk-local" && m2.LocalKeys.Count == 1 && m2.LocalKeys[0] == "disk-extra");

        var nullMergedKeys = ConfigFileReader.MergeKeys(null, fullLive);
        CheckTrue("merge: keys null disk (env-only) -> live pure", () => nullMergedKeys.UpstreamKey == "live-up" && nullMergedKeys.LocalKeys[0] == "live-extra");
        var nullLiveKeys = ConfigFileReader.MergeKeys(diskKeyOpts, null);
        CheckTrue("merge: keys null live -> disk pure", () => nullLiveKeys.UpstreamKey == "fresh"
            && nullLiveKeys.LocalKey is null && nullLiveKeys.LocalKeys.Count == 0);
    }

    // --------------------------------------------------------------
    // Log clearing: destructive operations require the admin key, the
    // activity buffer is emptied only after auth, and the audit log records
    // the clear. Event Log behaviour is exercised through the IEventLogStore
    // fake - these checks NEVER touch the machine's real Windows Event Log.
    // --------------------------------------------------------------
    static void TestLogClearing()
    {
        var adminKey = "admin-primary-key";
        var (svc, root, cfg, store, eventLogs) = MakeServiceWithStore(NewOptions());

        store.Add(new ActivityEntry { Timestamp = DateTimeOffset.UtcNow, Client = "test", Method = "GET", Path = "/one", Status = 200 });
        store.Add(new ActivityEntry { Timestamp = DateTimeOffset.UtcNow, Client = "test", Method = "POST", Path = "/two", Status = 401 });

        var noAuth = svc.ClearActivityLog(null);
        CheckTrue("logs: clear activity requires admin key", () => !noAuth.Ok && noAuth.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("logs: unauthorized clear keeps the entries", () => store.Count == 2);

        var wrongKey = svc.ClearActivityLog("wrong");
        CheckTrue("logs: clear activity wrong key rejected", () => !wrongKey.Ok && wrongKey.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("logs: wrong key keeps the entries", () => store.Count == 2);

        var cleared = svc.ClearActivityLog(adminKey);
        CheckTrue("logs: clear activity ok", () => cleared.Ok);
        CheckTrue("logs: activity buffer emptied", () => store.Count == 0);
        CheckTrue("logs: activity clear audited", () =>
            File.ReadAllText(Path.Combine(cfg, "data", "audit.log")).Contains("logs.clear.activity", StringComparison.Ordinal));

        // Unauthorized Event Log clear must not reach the log at all.
        var noAuthEvent = svc.ClearEventLog(null);
        CheckTrue("logs: clear event log requires admin key", () => !noAuthEvent.Ok && noAuthEvent.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("logs: unauthorized event log clear never calls the log", () => eventLogs.ClearCalls == 0);

        // Log does not exist -> success ("nothing to clear"), no Clear call, audited unavailable.
        eventLogs.ExistsResult = false;
        var missing = svc.ClearEventLog(adminKey);
        CheckTrue("logs: missing event log -> ok", () => missing.Ok);
        CheckTrue("logs: missing event log -> nothing to clear", () => missing.Message.Contains("nothing to clear", StringComparison.OrdinalIgnoreCase));
        CheckTrue("logs: missing event log -> no clear call", () => eventLogs.ClearCalls == 0);
        CheckTrue("logs: missing event log audited unavailable", () =>
        {
            var audit = File.ReadAllText(Path.Combine(cfg, "data", "audit.log"));
            return audit.Contains("\"logs.clear.eventlog\"", StringComparison.Ordinal)
                && audit.Contains("\"unavailable\"", StringComparison.Ordinal);
        });

        // Existing log -> success with the entry count, exactly one Clear call.
        eventLogs.ExistsResult = true;
        eventLogs.CountResult = 3;
        var clearedEvent = svc.ClearEventLog(adminKey);
        CheckTrue("logs: event log cleared ok", () => clearedEvent.Ok);
        CheckTrue("logs: event log message carries the count", () => clearedEvent.Message.Contains("3", StringComparison.Ordinal));
        CheckTrue("logs: event log cleared exactly once", () => eventLogs.ClearCalls == 1);

        // Clear throws -> clean internal failure, generic message, never rethrown.
        eventLogs.ThrowOnClear = true;
        AdminResult? throwing = null;
        CheckTrue("logs: event log clear failure never throws", () =>
        {
            try
            {
                throwing = svc.ClearEventLog(adminKey);
                return true;
            }
            catch
            {
                return false;
            }
        });
        CheckTrue("logs: event log clear failure is internal", () =>
            throwing is not null && !throwing.Ok && throwing.ErrorType == AdminResult.TypeInternal);
        CheckTrue("logs: event log failure message is generic", () =>
            throwing is not null
            && !SafeText(throwing).Contains("UnauthorizedAccess", StringComparison.OrdinalIgnoreCase)
            && !SafeText(throwing).Contains("InvalidOperationException", StringComparison.OrdinalIgnoreCase)
            && !SafeText(throwing).Contains("boom", StringComparison.OrdinalIgnoreCase));
        _ = root;
    }

    // --------------------------------------------------------------
    // Detection forensics clearing: same protected path as the activity buffer
    // (admin key re-check before the destructive in-memory clear, audited).
    // --------------------------------------------------------------
    static void TestClearDetections()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var detections = new DetectionStore();
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            detections,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        static DetectionEntry Entry(int i) => new(
            DateTimeOffset.UtcNow, "req" + i, "127.0.0.1", "default", "POST", "/v1/chat/completions",
            "model-x", "$.c", "format", "openai", 40, "abcdef0" + (i % 10));

        detections.AddRange(new[] { Entry(1), Entry(2) }, 100);

        var noAuth = svc.ClearDetections(null);
        CheckTrue("detections: clear requires admin key", () => !noAuth.Ok && noAuth.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("detections: unauthorized clear keeps the entries", () => detections.Count == 2);

        var wrongKey = svc.ClearDetections("wrong");
        CheckTrue("detections: clear wrong key rejected", () => !wrongKey.Ok && wrongKey.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("detections: wrong key keeps the entries", () => detections.Count == 2);

        var cleared = svc.ClearDetections(adminKey);
        CheckTrue("detections: clear ok", () => cleared.Ok);
        CheckTrue("detections: buffer emptied", () => detections.Count == 0);
        CheckTrue("detections: clear audited", () =>
            File.ReadAllText(Path.Combine(root, "data", "audit.log")).Contains("logs.clear.detections", StringComparison.Ordinal));
    }

    // --------------------------------------------------------------
    // Detection forensics: redaction.json round-trip (enabled/capacity), purge on disable,
    // and the empty Recent(0) contract.
    // --------------------------------------------------------------
    static void TestForensicsPersistence()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var detections = new DetectionStore();
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            detections,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var redaction = new JsonObject
        {
            ["enabled"] = true,
            ["detect"] = new JsonObject { ["byFieldName"] = true },
            ["allow"] = new JsonArray(),
            ["forensics"] = new JsonObject { ["enabled"] = true, ["capacity"] = 350 },
        };

        var applied = svc.ApplySecurity(redaction, null);
        CheckTrue("forensics: apply ok", () => applied.Ok);

        var disk = ConfigFileReader.ReadSecurity(paths.ConfigDir);
        CheckTrue("forensics: round-trip enabled+capacity", () => disk?.Redaction is { } section
            && section.Forensics.Enabled
            && section.Forensics.Capacity == 350);

        static DetectionEntry Entry(int i) => new(
            DateTimeOffset.UtcNow, "req" + i, "127.0.0.1", "default", "POST", "/v1/chat/completions",
            "model-x", "$.c", "format", "openai", 40, "abcdef0" + (i % 10));

        // Recent(0) means "no entries" - the caller asked for none.
        detections.AddRange(new[] { Entry(1) }, 100);
        CheckTrue("forensics: Recent(0) is empty", () => detections.Recent(0).Count == 0);
        CheckTrue("forensics: Recent(1) keeps the entry", () => detections.Recent(1).Count == 1);

        // Disabling forensics purges the in-memory buffer after the confirmed write.
        var disabled = svc.ApplySecurity(new JsonObject
        {
            ["enabled"] = true,
            ["forensics"] = new JsonObject { ["enabled"] = false, ["capacity"] = 200 },
        }, null);

        CheckTrue("forensics: disabling purges the buffer", () => disabled.Ok && detections.Count == 0);
        CheckTrue("forensics: disabling is persisted", () => ConfigFileReader.ReadSecurity(paths.ConfigDir)?.Redaction is { } section
            && !section.Forensics.Enabled);

        // Enabling them again keeps the buffer empty (nothing is replayed).
        var reEnabled = svc.ApplySecurity(new JsonObject
        {
            ["enabled"] = true,
            ["forensics"] = new JsonObject { ["enabled"] = true, ["capacity"] = 200 },
        }, null);
        CheckTrue("forensics: re-enabling keeps the buffer empty", () => reEnabled.Ok && detections.Count == 0);
    }

    // --------------------------------------------------------------
    // N2/N7: a save that does not disable forensics (section without "forensics", or the
    // feature already off with an empty buffer) must not purge, audit or add a banner.
    // --------------------------------------------------------------
    static void TestForensicsPurgeScope()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var detections = new DetectionStore();
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            detections,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        static DetectionEntry Entry(int i) => new(
            DateTimeOffset.UtcNow, "req" + i, "127.0.0.1", "default", "POST", "/v1/chat/completions",
            "model-x", "$.c", "format", "openai", 40, "abcdef0" + (i % 10));

        detections.AddRange(new[] { Entry(1), Entry(2) }, 100);

        // Redaction section WITHOUT "forensics": the setting is untouched, so is the buffer.
        var noForensics = svc.ApplySecurity(new JsonObject
        {
            ["enabled"] = true,
            ["detect"] = new JsonObject { ["byFieldName"] = true },
        }, null);

        var auditPath = Path.Combine(root, "data", "audit.log");
        CheckTrue("forensics: save without section keeps the buffer", () => noForensics.Ok && detections.Count == 2);
        CheckTrue("forensics: save without section does not audit a clear", () =>
            !File.Exists(auditPath) || !File.ReadAllText(auditPath).Contains("logs.clear.detections", StringComparison.Ordinal));
        CheckTrue("forensics: save without section adds no banner", () =>
            noForensics.Message == "Security settings applied and the engine reloaded.");

        // Explicitly disabling with an EMPTY buffer: also silent (no empty audit line/banner).
        detections.Clear();
        var disabledEmpty = svc.ApplySecurity(new JsonObject
        {
            ["enabled"] = true,
            ["forensics"] = new JsonObject { ["enabled"] = false, ["capacity"] = 200 },
        }, null);

        CheckTrue("forensics: disabling with an empty buffer stays silent", () => disabledEmpty.Ok
            && detections.Count == 0
            && disabledEmpty.Message == "Security settings applied and the engine reloaded.");
        CheckTrue("forensics: empty-buffer disable does not audit a clear", () =>
            !File.ReadAllText(auditPath).Contains("logs.clear.detections", StringComparison.Ordinal));
    }

    // --------------------------------------------------------------
    // Detection forensics round-trip through the WRITE path: ApplySecurity writes
    // redaction.json, ConfigFileReader re-reads it (the UI reads the file, not the
    // debounced live snapshot) and the security view exposes the saved values.
    // Turning forensics off also purges the in-memory buffer (m1).
    // --------------------------------------------------------------
    static void TestForensicsRoundTrip()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var detections = new DetectionStore();
        var options = NewOptions();
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(options),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore(),
            detections,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var on = JsonNode.Parse("{\"enabled\":true,\"forensics\":{\"enabled\":true,\"capacity\":500}}")!;
        var applied = svc.ApplySecurity(on, null);
        CheckTrue("forensics-roundtrip: apply ok", () => applied.Ok);

        var disk = ConfigFileReader.ReadSecurity(paths.ConfigDir);
        CheckTrue("forensics-roundtrip: disk keeps enabled/capacity", () =>
            disk?.Redaction?.Forensics is { Enabled: true, Capacity: 500 });

        var facade = new HostDashboardFacade(
            new TestOptionsMonitor<ProxyOptions>(options),
            new ActivityStore(),
            paths,
            new KeyMetaStore(paths),
            detections);

        var view = facade.GetSecurityOptionsFromDisk();
        CheckTrue("forensics-roundtrip: security view exposes saved values", () => view is not null
            && view.Redaction.Forensics.Enabled
            && view.Redaction.Forensics.Capacity == 500);

        // m1: turning forensics off (write confirmed) purges the in-memory buffer and audits it.
        static DetectionEntry Entry(int i) => new(
            DateTimeOffset.UtcNow, "req" + i, "127.0.0.1", "default", "POST", "/v1/chat/completions",
            "model-x", "$.c", "format", "openai", 40, "abcdef0" + (i % 10));

        detections.AddRange(new[] { Entry(1), Entry(2) }, 100);
        CheckTrue("forensics-roundtrip: buffer seeded", () => detections.Count == 2);

        var off = JsonNode.Parse("{\"enabled\":true,\"forensics\":{\"enabled\":false,\"capacity\":500}}")!;
        var disabled = svc.ApplySecurity(off, null);
        CheckTrue("forensics-roundtrip: disable applied", () => disabled.Ok);
        CheckTrue("forensics-roundtrip: disable purges buffer", () => detections.Count == 0);
        CheckTrue("forensics-roundtrip: purge audited", () =>
            File.ReadAllText(Path.Combine(root, "data", "audit.log")).Contains("logs.clear.detections", StringComparison.Ordinal));

        var viewOff = facade.GetSecurityOptionsFromDisk();
        CheckTrue("forensics-roundtrip: view shows disabled", () => viewOff is not null
            && !viewOff.Redaction.Forensics.Enabled);
    }

    // --------------------------------------------------------------
    // DetectionRecord -> DetectionEntry -> DetectionView round-trip. Both records carry
    // 15 positional parameters and Name/Sep are adjacent strings (a swap compiles today),
    // so the mapping is pinned with distinct marker values.
    // --------------------------------------------------------------
    static void TestDetectionViewRoundTrip()
    {
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var detections = new DetectionStore();
        var options = NewOptions();

        var record = new DetectionRecord("$.c", "context", "key_in_text", 12, "deadbeef", "token", ":", "\"");
        CheckTrue("detections round-trip: DetectionRecord positional shape", () =>
            record.Name == "token" && record.Sep == ":" && record.Quote == "\"");

        // Production mapping order (ProxyMiddleware): Name, Sep, Quote - all positional.
        var entry = new DetectionEntry(
            DateTimeOffset.UtcNow, "req-rt", "127.0.0.1", "default", "POST", "/v1/chat/completions",
            "model-x", record.JsonPath, record.Layer, record.Kind, record.Length, record.Fingerprint,
            record.Name, record.Sep, record.Quote);
        CheckTrue("detections round-trip: DetectionEntry positional shape", () =>
            entry.Name == "token" && entry.Sep == ":" && entry.Quote == "\"");

        detections.AddRange(new[] { entry }, 100);

        var facade = new HostDashboardFacade(
            new TestOptionsMonitor<ProxyOptions>(options),
            new ActivityStore(),
            paths,
            new KeyMetaStore(paths),
            detections);

        var view = facade.GetDetections(10).SingleOrDefault();
        CheckTrue("detections round-trip: name/sep/quote order preserved", () => view is not null
            && view.Name == "token" && view.Sep == ":" && view.Quote == "\"");

        // None of the forensic types may expose a value/raw property.
        CheckTrue("detections round-trip: no value/raw property", () =>
            !HasValueOrRawProperty(typeof(DetectionRecord))
            && !HasValueOrRawProperty(typeof(DetectionEntry))
            && !HasValueOrRawProperty(typeof(DetectionView)));
    }

    static bool HasValueOrRawProperty(Type type) => type.GetProperties().Any(p =>
        p.Name.Equals("value", StringComparison.OrdinalIgnoreCase)
        || p.Name.Equals("raw", StringComparison.OrdinalIgnoreCase));

    // --------------------------------------------------------------
    // Pattern column formatting (shared by the Security page): "-" when the row has no
    // shape, otherwise `name sep` plus a quoted ellipsis for quoted values.
    // --------------------------------------------------------------
    static void TestDetectionPattern()
    {
        Check("pattern cell: no shape -> dash", DetectionPattern.Format(null, null, null) == "-");
        Check("pattern cell: unquoted context", DetectionPattern.Format("token", "=", "") == "token =");
        Check("pattern cell: double-quoted context", DetectionPattern.Format("token", ":", "\"") == "token : \"\u2026\"");
        Check("pattern cell: single-quoted context", DetectionPattern.Format("password", "=", "'") == "password = '\u2026'");
    }

    // --------------------------------------------------------------
    // UI session cookie: the signing key derives from the primary local key, so a service
    // restart keeps the session and a key rotation kills it.
    // --------------------------------------------------------------
    static void TestUiSessionManager()
    {
        var options = NewOptions();
        var sessions = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(options));
        var token = sessions.CreateToken();

        CheckTrue("ui-session: token validates on the same instance", () => sessions.Validate(token));

        // New instance + same local key = a service restart (this used to invalidate everything).
        var afterRestart = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(NewOptions()));
        CheckTrue("ui-session: survives a restart", () => afterRestart.Validate(token));

        // Rotating the primary local key must invalidate every existing session.
        var rotated = NewOptions();
        rotated.Keys.LocalKey = options.Keys.LocalKey + "-rotated";
        var afterRotation = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(rotated));
        CheckTrue("ui-session: key rotation invalidates", () => !afterRotation.Validate(token));

        // Tampered signature: flip the first signature char (a full base64 group, so the decoded
        // MAC always changes - the last char carries padding bits and may decode identically).
        var dot = token.IndexOf('.');
        var signature = token[(dot + 1)..];
        var tamperedSignature = (signature[0] == 'A' ? 'B' : 'A') + signature[1..];
        var tampered = token[..(dot + 1)] + tamperedSignature;
        CheckTrue("ui-session: tampered token rejected", () => !sessions.Validate(tampered));

        CheckTrue("ui-session: null/empty rejected", () => !sessions.Validate(null) && !sessions.Validate(string.Empty));

        // Multi-key-only config (no primary LocalKey): the signing key comes from the
        // multi-keys - stable across restarts, order-insensitive, but never predictable.
        static ProxyOptions MultiConfig(params string[] keys)
        {
            var o = NewOptions();
            o.Keys.LocalKey = string.Empty;
            o.Keys.LocalKeys = keys.ToList();
            return o;
        }

        var multiSessions = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(MultiConfig("alpha", "beta")));
        var multiToken = multiSessions.CreateToken();
        CheckTrue("ui-session: multi-key survives a restart (order-insensitive)", () =>
            new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(MultiConfig("beta", "alpha"))).Validate(multiToken));

        CheckTrue("ui-session: multi-key rotation invalidates", () =>
            !new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(MultiConfig("alpha", "gamma"))).Validate(multiToken));

        // No key at all: ephemeral signing key - a restart must invalidate, otherwise the
        // shared constant would allow cookie forgery without knowing any key.
        static ProxyOptions Keyless()
        {
            var o = NewOptions();
            o.Keys.LocalKey = string.Empty;
            o.Keys.LocalKeys = new List<string>();
            return o;
        }

        var keylessSessions = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(Keyless()));
        var keylessToken = keylessSessions.CreateToken();
        CheckTrue("ui-session: no keys validates on the same instance", () => keylessSessions.Validate(keylessToken));
        CheckTrue("ui-session: no keys does not survive a restart", () =>
            !new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(Keyless())).Validate(keylessToken));
    }

    // --------------------------------------------------------------
    // UI session middleware: Blazor circuit endpoints fail fast with 401 (a 302 to the HTML
    // login page hangs the reconnect loop), while the login page/static assets stay reachable
    // and normal pages still redirect to the login form.
    // --------------------------------------------------------------
    static void TestUiSessionMiddleware()
    {
        var options = NewOptions();
        var sessions = new UiSessionManager(new TestOptionsMonitor<ProxyOptions>(options));
        var validCookie = sessions.CreateToken();

        static (UiSessionMiddleware Middleware, Func<bool> NextCalled) Build(ProxyOptions options, UiSessionManager sessions)
        {
            var called = false;
            var middleware = new UiSessionMiddleware(
                _ => { called = true; return Task.CompletedTask; },
                sessions,
                new TestOptionsMonitor<ProxyOptions>(options),
                new RateLimiter(new RateLimitOptions()));
            return (middleware, () => called);
        }

        static DefaultHttpContext Request(string path, string? cookie)
        {
            var ctx = new DefaultHttpContext();
            ctx.Request.Method = HttpMethods.Get;
            ctx.Request.Path = path; // no path base: UsePathBase strips it before this middleware
            if (cookie is not null)
            {
                ctx.Request.Headers.Cookie = UiSessionManager.CookieName + "=" + cookie;
            }
            return ctx;
        }

        static int Invoke(UiSessionMiddleware middleware, DefaultHttpContext ctx)
        {
            middleware.InvokeAsync(ctx).GetAwaiter().GetResult();
            return ctx.Response.StatusCode;
        }

        // 1. Valid session: /_blazor is gated but the request goes through.
        var (withSession, withSessionNext) = Build(options, sessions);
        var allowed = Request("/_blazor", validCookie);
        CheckTrue("ui-mw: valid session reaches /_blazor", () => Invoke(withSession, allowed) == 200 && withSessionNext());

        // 2-4. No session: every circuit endpoint must be 401 (never a 302 to HTML).
        var (circuit, circuitNext) = Build(options, sessions);
        var plain = Request("/_blazor", null);
        var negotiate = Request("/_blazor/negotiate", null);
        var upper = Request("/_BLAZOR/NEGOTIATE", null);
        CheckTrue("ui-mw: /_blazor without session -> 401", () => Invoke(circuit, plain) == 401 && !circuitNext());
        CheckTrue("ui-mw: /_blazor/negotiate without session -> 401", () => Invoke(circuit, negotiate) == 401 && !circuitNext());
        CheckTrue("ui-mw: circuit matcher is case-insensitive", () => Invoke(circuit, upper) == 401 && !circuitNext());

        // 5 + 7. The login page and static assets stay reachable without a session.
        var (publics, publicsNext) = Build(options, sessions);
        CheckTrue("ui-mw: /login stays public", () => Invoke(publics, Request("/login", null)) == 200 && publicsNext());

        var (assets, assetsNext) = Build(options, sessions);
        CheckTrue("ui-mw: static assets stay public", () => Invoke(assets, Request("/app.css", null)) == 200 && assetsNext());

        // 6. A normal page without a session redirects to the login form.
        var (pages, pagesNext) = Build(options, sessions);
        var page = Request("/security", null);
        CheckTrue("ui-mw: page without session -> 302 login", () => Invoke(pages, page) == StatusCodes.Status302Found
            && page.Response.Headers.Location == "/admin/ui/login"
            && !pagesNext());

        // 8. The matcher is precise: "/_blazorx" is NOT a circuit endpoint (falls to the redirect).
        var (near, nearNext) = Build(options, sessions);
        CheckTrue("ui-mw: /_blazorx is not a circuit endpoint", () =>
            Invoke(near, Request("/_blazorx", null)) == StatusCodes.Status302Found && !nearNext());
    }

    // --------------------------------------------------------------
    // Log clearing resilience (review fixes):
    //  R3 - a failing audit write must NOT fail (or undo) the destructive clear;
    //  R2 - concurrent audit appends must all land as parseable JSONL lines;
    //  generic message - the Event Log failure must not leak the exception text,
    //  machine paths or the exception type.
    // --------------------------------------------------------------
    static void TestLogClearingResilience()
    {
        var adminKey = "admin-primary-key";

        // R3: DataDir is a FILE, so AuditLog's Directory.CreateDirectory fails and
        // every audit append throws. The clear must still succeed and say so.
        var root = TempRoot();
        File.WriteAllText(Path.Combine(root, "blocked"), "x");
        var paths = new DashboardPaths(root, root, Path.Combine(root, "blocked"));
        var backups = new ConfigBackup(paths);
        var activity = new ActivityStore();
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            activity,
            new FakeEventLogStore(),
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        activity.Add(new ActivityEntry { Timestamp = DateTimeOffset.UtcNow, Client = "test", Method = "GET", Path = "/one", Status = 200 });
        activity.Add(new ActivityEntry { Timestamp = DateTimeOffset.UtcNow, Client = "test", Method = "POST", Path = "/two", Status = 401 });

        var auditFailed = svc.ClearActivityLog(adminKey);
        CheckTrue("logs-audit: failing audit does not fail the clear", () => auditFailed.Ok);
        CheckTrue("logs-audit: failing audit still empties the buffer", () => activity.Count == 0);
        CheckTrue("logs-audit: failing audit is disclosed to the caller", () =>
            auditFailed.Message.Contains("audit entry could not be written", StringComparison.OrdinalIgnoreCase));

        // R2: 50 concurrent appends -> 50 non-empty, individually parseable JSON lines.
        var auditRoot = TempRoot();
        var auditPaths = new DashboardPaths(auditRoot, auditRoot, Path.Combine(auditRoot, "data"));
        var audit = new AuditLog(auditPaths);
        Parallel.For(0, 50, i => audit.Append("test", "t", "ok", "-"));

        var lines = File.ReadAllLines(auditPaths.AuditLogPath).Where(l => l.Length > 0).ToList();
        CheckTrue("audit: 50 concurrent appends produce 50 lines", () => lines.Count == 50);
        CheckTrue("audit: every concurrent line is valid JSON", () =>
        {
            foreach (var line in lines)
            {
                try
                {
                    using var doc = JsonDocument.Parse(line);
                }
                catch (JsonException)
                {
                    return false;
                }
            }

            return true;
        });

        // Generic message: the exception carries "Access denied" + a machine path, none
        // of which may reach the caller.
        var genericRoot = TempRoot();
        var genericPaths = new DashboardPaths(genericRoot, genericRoot, Path.Combine(genericRoot, "data"));
        var genericBackups = new ConfigBackup(genericPaths);
        var throwingLogs = new FakeEventLogStore
        {
            ExistsResult = true,
            ClearException = new UnauthorizedAccessException(@"Access denied for C:\Services\AIRouterProxy"),
        };
        var genericSvc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            genericPaths,
            genericBackups,
            new ReloadConfirmer(genericBackups),
            new KeyMetaStore(genericPaths),
            new AuditLog(genericPaths),
            new ActivityStore(),
            throwingLogs,
            new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance);

        var denied = genericSvc.ClearEventLog(adminKey);
        const string expected = "Could not clear the Windows Event Log - it may require elevated rights or be in use.";
        CheckTrue("logs-eventlog: failure message is exactly the generic one", () => denied.Message == expected);
        CheckTrue("logs-eventlog: failure leaks no exception detail", () =>
            !SafeText(denied).Contains("Access denied", StringComparison.OrdinalIgnoreCase)
            && !SafeText(denied).Contains(@"C:\Services", StringComparison.OrdinalIgnoreCase)
            && !SafeText(denied).Contains("UnauthorizedAccess", StringComparison.OrdinalIgnoreCase));
    }

    // --------------------------------------------------------------
    // Log clearing safety (review fix M6): the destructive clears touch ONLY
    // the in-memory activity buffer and the (fake) Event Log. The audit trail
    // and the config files/backups are never deleted or modified - they are
    // not clearable through this surface.
    // --------------------------------------------------------------
    static void TestLogClearingSafety()
    {
        var adminKey = "admin-primary-key";
        var (svc, root, cfg, store, eventLogs) = MakeServiceWithStore(NewOptions());

        // Pre-existing audit trail (sentinel line) + a config file with a backup.
        var dataDir = Path.Combine(root, "data");
        Directory.CreateDirectory(dataDir);
        var auditPath = Path.Combine(dataDir, "audit.log");
        const string sentinel = "{\"ts\":\"sentinel\",\"action\":\"pre-existing\"}";
        File.WriteAllText(auditPath, sentinel + Environment.NewLine);

        var routesPath = Path.Combine(cfg, "routes.json");
        const string routesContent = "{\"Proxy\":{\"Routes\":[]}}";
        File.WriteAllText(routesPath, routesContent);

        var backups = new ConfigBackup(new DashboardPaths(root, root, dataDir));
        var created = backups.Backup(cfg, "routes.json");
        CheckTrue("logs-safety: routes.json backup created", () => created.Count == 1 && File.Exists(created[0]));

        store.Add(new ActivityEntry { Timestamp = DateTimeOffset.UtcNow, Client = "test", Method = "GET", Path = "/one", Status = 200 });
        eventLogs.ExistsResult = true;
        eventLogs.CountResult = 5;

        var activity = svc.ClearActivityLog(adminKey);
        var eventLog = svc.ClearEventLog(adminKey);
        CheckTrue("logs-safety: both clears succeed", () => activity.Ok && eventLog.Ok);
        CheckTrue("logs-safety: activity buffer emptied", () => store.Count == 0);
        CheckTrue("logs-safety: event log cleared", () => eventLogs.ClearCalls == 1);

        // Nothing besides the logs: audit trail keeps its pre-existing line, routes.json
        // keeps its exact content and the backup survives.
        CheckTrue("logs-safety: audit trail keeps the pre-existing line", () =>
            File.Exists(auditPath) && File.ReadAllText(auditPath).Contains(sentinel, StringComparison.Ordinal));
        CheckTrue("logs-safety: routes.json is untouched", () =>
            File.Exists(routesPath) && File.ReadAllText(routesPath) == routesContent);
        CheckTrue("logs-safety: routes.json backup survives the clears", () => File.Exists(created[0]));

        // Wrong key on the Event Log: rejected before any destructive call.
        var (svc2, _, _, _, eventLogs2) = MakeServiceWithStore(NewOptions());
        eventLogs2.ExistsResult = true;
        eventLogs2.CountResult = 5;
        var wrong = svc2.ClearEventLog("wrong-key");
        CheckTrue("logs-safety: wrong key rejected for the event log", () =>
            !wrong.Ok && wrong.ErrorType == AdminResult.TypeAuthentication);
        CheckTrue("logs-safety: wrong key never calls the event log", () => eventLogs2.ClearCalls == 0);
        CheckTrue("logs-safety: wrong key never touches the log at all", () => eventLogs2.ExistsCalls == 0);

        // A failing Count is stat-only: the clear must still happen, message without a count.
        var (svc3, _, _, _, eventLogs3) = MakeServiceWithStore(NewOptions());
        eventLogs3.ExistsResult = true;
        eventLogs3.ThrowOnCount = true;
        var countFailed = svc3.ClearEventLog(adminKey);
        CheckTrue("logs-safety: failing count does not abort the clear", () =>
            countFailed.Ok && eventLogs3.ClearCalls == 1);
        CheckTrue("logs-safety: message omits the count when it is unknown", () =>
            !countFailed.Message.Contains("entries", StringComparison.OrdinalIgnoreCase));
    }

    // --------------------------------------------------------------
    // Log clearing with a broken logging provider (review N-A/N-B): in
    // production the only logging provider is the Event Log being cleared,
    // so a LogWarning can itself throw (log full/removed/source
    // unregistered). That warning must never escape and mask the failure.
    // --------------------------------------------------------------
    static void TestLogClearingLoggingFailure()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var svc = new DashboardAdminService(
            new TestOptionsMonitor<ProxyOptions>(NewOptions()),
            paths,
            backups,
            new ReloadConfirmer(backups),
            new KeyMetaStore(paths),
            new AuditLog(paths),
            new ActivityStore(),
            new FakeEventLogStore { ExistsResult = true, ThrowOnClear = true },
            new DetectionStore(),
            new ThrowingLogger());

        AdminResult? result = null;
        CheckTrue("logs-logger: a throwing LogWarning never escapes", () =>
        {
            try
            {
                result = svc.ClearEventLog(adminKey);
                return true;
            }
            catch
            {
                return false;
            }
        });
        CheckTrue("logs-logger: failure is still internal", () =>
            result is not null && !result.Ok && result.ErrorType == AdminResult.TypeInternal);
        CheckTrue("logs-logger: generic message is preserved", () =>
            result is not null
            && result.Message == "Could not clear the Windows Event Log - it may require elevated rights or be in use.");
    }

    private static ProxyOptions NewOptions()
        => new()
        {
            Keys = new KeyOptions
            {
                LocalKey = "admin-primary-key",
                LocalKeys = new List<string>(),
                UpstreamKey = "sk-global-default",
            },
            RouteKeys = new Dictionary<string, string>(StringComparer.Ordinal) { ["openai-main"] = "sk-aaaaaaaaaaaaaaaaaaaa" },
            Routes = new List<RouteOptions>
            {
                new() { Name = "openai", Prefix = "/openai", Upstream = "https://api.openai.com", KeyRef = "openai-main" },
            },
            Redaction = new RedactionOptions { Enabled = true },
            Inspection = new InspectionOptions { Enabled = true },
            RateLimit = new RateLimitOptions { Enabled = false },
        };

    static string B64UrlOfHex(string hex)
        => Convert.ToBase64String(Convert.FromHexString(hex)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // --------------------------------------------------------------
    // Transport/Endpoint attestation (Phase 2) - route validator + admin actions.
    // --------------------------------------------------------------

    static void TestRouteValidatorTransport()
    {
        RouteDraft Make(RouteTransportDraft t) => new("rt", "/rt", "https://api.example.com", "", null, 0, 0, null, t);
        var known = new HashSet<string>(StringComparer.Ordinal);

        // Null transport: no transport errors.
        RouteValidator.Validate(new[] { Make(null!) }, known, out var errors0, out _);
        CheckTrue("transport-val: null transport passes", () => errors0.Count == 0);

        // Default section passes.
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft()) }, known, out var clean, out _);
        CheckTrue("transport-val: default section passes", () => clean.Count == 0);

        // Bad enforce.
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(Enforce: "kill")) }, known, out var badEnforce, out _);
        CheckTrue("transport-val: bad enforce rejected", () => badEnforce.Any(e => e.Contains("enforce", StringComparison.Ordinal)));

        // Bad graceDays / probeHours.
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(GraceDays: -1)) }, known, out var badGrace, out _);
        CheckTrue("transport-val: negative graceDays rejected", () => badGrace.Any(e => e.Contains("graceDays", StringComparison.Ordinal)));

        // 0 is accepted by the model but the kernel would apply the 7-day default - reject it.
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(GraceDays: 0)) }, known, out var zeroGrace, out _);
        CheckTrue("transport-val: graceDays 0 rejected (kernel would apply 7)", () =>
            zeroGrace.Any(e => e.Contains("graceDays", StringComparison.Ordinal)));
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(GraceDays: 1)) }, known, out var oneGrace, out _);
        CheckTrue("transport-val: graceDays 1 accepted", () => oneGrace.Count == 0);
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(GraceDays: 365)) }, known, out var maxGrace, out _);
        CheckTrue("transport-val: graceDays 365 accepted", () => maxGrace.Count == 0);

        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(ProbeHours: 9999)) }, known, out var badProbe, out _);
        CheckTrue("transport-val: probeHours out of range rejected", () => badProbe.Any(e => e.Contains("probeHours", StringComparison.Ordinal)));

        // Bad / valid tlsFloor.
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(TlsFloor: "1.1")) }, known, out var badFloor, out _);
        CheckTrue("transport-val: bad tlsFloor rejected", () => badFloor.Any(e => e.Contains("tlsFloor", StringComparison.Ordinal)));
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(Enforce: "block", TlsFloor: "1.3", GraceDays: 14, ProbeHours: 24)) }, known, out var good, out _);
        CheckTrue("transport-val: valid section passes", () => good.Count == 0);

        // Pins: hex + base64url pass; junk rejected.
        var hexPin = string.Concat(Enumerable.Repeat("ab", 32));
        var okPins = new List<string> { hexPin, B64UrlOfHex(hexPin) };
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(Pins: okPins)) }, known, out var goodPins, out _);
        CheckTrue("transport-val: valid pins pass", () => goodPins.Count == 0);
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(Pins: new List<string> { "short-pin" })) }, known, out var badPin, out _);
        CheckTrue("transport-val: invalid pin rejected", () => badPin.Any(e => e.Contains("pin", StringComparison.Ordinal)));

        // Expected IPs: ip + cidr (v4/v6) pass; garbage rejected.
        var okIps = new List<string> { "10.0.0.5", "192.168.0.0/16", "2001:db8::/32" };
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(ExpectedIps: okIps)) }, known, out var goodIps, out _);
        CheckTrue("transport-val: valid ips pass", () => goodIps.Count == 0);
        RouteValidator.Validate(new[] { Make(new RouteTransportDraft(ExpectedIps: new List<string> { "not-an-ip", "10.0.0.0/33" })) }, known, out var badIps, out _);
        CheckTrue("transport-val: invalid ips rejected", () => badIps.Any(e => e.Contains("expected IP", StringComparison.Ordinal)));
    }

    // --------------------------------------------------------------
    // GET projection (RouteDraftJson.ToAdminJson) and the read-side normalization of the
    // values the kernel coerces (graceDays <= 0 -> 7, probeHours <= 0 -> 0). A hand-edited
    // 0 must surface as the effective 7 and survive a table save as 7 (never 1).
    // --------------------------------------------------------------
    static void TestRouteDraftProjection()
    {
        static RouteDraft Draft(RouteTransportDraft? transport, Dictionary<string, string>? headers = null)
            => new("rt", "/rt", "https://api.example.com", "", null, 0, 0, headers, transport);

        // Read side: the effective value the kernel applies is projected.
        var coerced = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { GraceDays = 0, ProbeHours = -5 });
        CheckTrue("transport-read: graceDays 0 projects the kernel's 7", () => coerced?.GraceDays == 7);
        CheckTrue("transport-read: negative probeHours projects 0", () => coerced?.ProbeHours == 0);
        var inRange = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { GraceDays = 14, ProbeHours = 24 });
        CheckTrue("transport-read: in-range values are untouched", () => inRange?.GraceDays == 14 && inRange?.ProbeHours == 24);

        // poolLifetimeMinutes is not editable in the UI, so the read side projects the
        // effective value (the kernel ignores <= 0) and a hand-edited value cannot block
        // the save of a field the operator never sees.
        var negativePool = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { PoolLifetimeMinutes = -5 });
        CheckTrue("transport-read: negative poolLifetimeMinutes projects null", () => negativePool?.PoolLifetimeMinutes is null);
        var zeroPoolRead = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { PoolLifetimeMinutes = 0 });
        CheckTrue("transport-read: zero poolLifetimeMinutes projects null", () => zeroPoolRead?.PoolLifetimeMinutes is null);
        var positivePool = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { PoolLifetimeMinutes = 30 });
        CheckTrue("transport-read: positive poolLifetimeMinutes is untouched", () => positivePool?.PoolLifetimeMinutes == 30);

        // GET: a route without a section still carries the key, as null.
        var plain = RouteDraftJson.ToAdminJson(Draft(null));
        CheckTrue("routes-get: transport is null without a section", () =>
            plain.ContainsKey("transport") && plain["transport"] is null);
        CheckTrue("routes-get: headers are projected", () => plain["headers"] is JsonObject h && h.Count == 0);

        // GET: a full section keeps every field.
        var pin = string.Concat(Enumerable.Repeat("ab", 32));
        var full = RouteDraftJson.ToAdminJson(Draft(new RouteTransportDraft(
            Enabled: true,
            PoolLifetimeMinutes: 30,
            ExpectedIps: new List<string> { "10.0.0.0/8" },
            TlsFloor: "1.3",
            GraceDays: 14,
            Enforce: "block",
            Pins: new List<string> { pin },
            ProbeHours: 24)));
        var ft = full["transport"] as JsonObject;
        CheckTrue("routes-get: section fields are projected", () =>
            ft?["enabled"]?.GetValue<bool>() == true
            && ft["enforce"]?.GetValue<string>() == "block"
            && ft["graceDays"]?.GetValue<int>() == 14
            && ft["probeHours"]?.GetValue<int>() == 24
            && ft["tlsFloor"]?.GetValue<string>() == "1.3"
            && ft["poolLifetimeMinutes"]?.GetValue<int>() == 30
            && ft["pins"] is JsonArray p && p.Count == 1 && p[0]?.GetValue<string>() == pin
            && ft["expectedIps"] is JsonArray ips && ips.Count == 1 && ips[0]?.GetValue<string>() == "10.0.0.0/8");

        // GET: enabled=null writes no "enabled" key (the route inherits the global switch).
        var inherited = RouteDraftJson.ToAdminJson(Draft(new RouteTransportDraft(Enabled: null, GraceDays: 7)));
        CheckTrue("routes-get: enabled null omits the key", () =>
            inherited["transport"] is JsonObject it && !it.ContainsKey("enabled"));

        // GET: graceDays 0 in routes.json is projected as 7; saving that table keeps 7.
        var seeded = RouteDraftJson.FromRouteOptions(new RouteOptions
        {
            Name = "anthropic",
            Prefix = "/anthropic",
            Upstream = "https://api.anthropic.com",
            KeyRef = "",
            Transport = new RouteTransportOptions { GraceDays = 0 },
        });
        CheckTrue("routes-get: graceDays 0 in routes.json projects 7", () =>
            RouteDraftJson.ToAdminJson(seeded)["transport"]?["graceDays"]?.GetValue<int>() == 7);

        var (svc, _, cfg) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfg, "routes.json"),
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"transport\":{\"graceDays\":0}}]}}");
        var saved = svc.ApplyRoutes(new List<RouteDraft> { seeded });
        var savedRoute = AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject root
                         && root["Proxy"]?["Routes"] is JsonArray arr
                         && arr[0] is JsonObject first
            ? first
            : null;
        CheckTrue("routes-get: saving the projected table keeps 7 (never 1)", () =>
            saved.Ok && savedRoute?["transport"]?["graceDays"]?.GetValue<int>() == 7);

        // Out-of-range values the kernel applies as-is are NOT clamped on read: a
        // hand-edited 400 surfaces as 400 and the save is rejected with the validator's
        // message (the UI no longer rewrites it to 365 behind the operator's back).
        var outOfRange = RouteDraftJson.FromTransportOptions(new RouteTransportOptions { GraceDays = 400 });
        CheckTrue("transport-read: graceDays 400 is not clamped", () => outOfRange?.GraceDays == 400);

        var (svcOut, _, cfgOut) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgOut, "routes.json"),
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"transport\":{\"graceDays\":400}}]}}");
        var rejected = svcOut.ApplyRoutes(new List<RouteDraft>
        {
            RouteDraftJson.FromRouteOptions(new RouteOptions
            {
                Name = "anthropic",
                Prefix = "/anthropic",
                Upstream = "https://api.anthropic.com",
                KeyRef = "",
                Transport = new RouteTransportOptions { GraceDays = 400 },
            }),
        });
        CheckTrue("routes-get: graceDays 400 save is rejected by the validator", () =>
            !rejected.Ok
            && rejected.Errors?.Any(e => e.Contains("between 1 and 365", StringComparison.Ordinal)) == true);

        // Reserved header names stay case-insensitive (Host/HOST both rejected).
        var known = new HashSet<string>(StringComparer.Ordinal);
        RouteValidator.Validate(
            new[] { Draft(null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Host"] = "x" }) },
            known, out var hostErr, out _);
        CheckTrue("route-val: header 'Host' rejected", () => hostErr.Any(e => e.Contains("reserved", StringComparison.Ordinal)));
        RouteValidator.Validate(
            new[] { Draft(null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["HOST"] = "x" }) },
            known, out var upperErr, out _);
        CheckTrue("route-val: header 'HOST' rejected (case-insensitive)", () => upperErr.Any(e => e.Contains("reserved", StringComparison.Ordinal)));

        // poolLifetimeMinutes: negatives are rejected, 0 is fine.
        RouteValidator.Validate(new[] { Draft(new RouteTransportDraft(PoolLifetimeMinutes: -1)) }, known, out var badPool, out _);
        CheckTrue("transport-val: negative poolLifetimeMinutes rejected", () =>
            badPool.Any(e => e.Contains("poolLifetimeMinutes", StringComparison.Ordinal)));
        RouteValidator.Validate(new[] { Draft(new RouteTransportDraft(PoolLifetimeMinutes: 0)) }, known, out var zeroPool, out _);
        CheckTrue("transport-val: poolLifetimeMinutes 0 accepted", () => zeroPool.Count == 0);
    }

    // --------------------------------------------------------------
    // Rename semantics: the server preserves headers/transport by route NAME, so the UI
    // marks the existing sections touched when the name changes and the draft carries them.
    // RouteEditRules.NameChanged is the testable half of that rule (the Razor row calls it).
    // --------------------------------------------------------------
    static void TestRouteRenamePreservesSections()
    {
        CheckTrue("route-rename: changed name detected", () => RouteEditRules.NameChanged("anthropic", "claude"));
        CheckTrue("route-rename: same name is not a rename", () => !RouteEditRules.NameChanged("anthropic", "anthropic"));
        CheckTrue("route-rename: surrounding whitespace is not a rename", () => !RouteEditRules.NameChanged("anthropic", " anthropic "));
        CheckTrue("route-rename: naming a new row is a rename", () => RouteEditRules.NameChanged("", "claude"));

        var seed =
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"headers\":{\"anthropic-version\":\"2023-06-01\"}," +
            "\"transport\":{\"enabled\":true,\"enforce\":\"observe\",\"graceDays\":7}}]}}";

        static JsonObject? RouteAt(string cfg)
            => AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject root
               && root["Proxy"] is JsonObject proxy
               && proxy["Routes"] is JsonArray array
               && array[0] is JsonObject route
                ? route
                : null;

        var loadedHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["anthropic-version"] = "2023-06-01",
        };

        // Rename + sections carried (what the UI sends after OnNameChanged): preserved.
        var (svc, _, cfg) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfg, "routes.json"), seed);
        var renamed = svc.ApplyRoutes(new List<RouteDraft>
        {
            new("claude", "/anthropic", "https://api.anthropic.com", "", null, 0, 0,
                loadedHeaders,
                new RouteTransportDraft(Enabled: true, Enforce: "observe", GraceDays: 7)),
        });
        var renamedRoute = RouteAt(cfg);
        CheckTrue("route-rename: rename saves", () => renamed.Ok);
        CheckTrue("route-rename: headers survive when the draft carries them", () =>
            renamedRoute?["name"]?.GetValue<string>() == "claude"
            && renamedRoute?["headers"] is JsonObject h
            && h["anthropic-version"]?.GetValue<string>() == "2023-06-01");
        CheckTrue("route-rename: transport survives when the draft carries it", () =>
            renamedRoute?["transport"] is JsonObject t && t["enabled"]?.GetValue<bool>() == true);

        // Control: the same rename WITHOUT the sections (the bug the UI flag prevents)
        // loses them - documenting why OnNameChanged marks them touched.
        var (svcPlain, _, cfgPlain) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgPlain, "routes.json"), seed);
        var lost = svcPlain.ApplyRoutes(new List<RouteDraft>
        {
            new("claude", "/anthropic", "https://api.anthropic.com", "", null, 0, 0, null, null),
        });
        var lostRoute = RouteAt(cfgPlain);
        CheckTrue("route-rename: without the sections the rename drops them (control)", () =>
            lost.Ok && lostRoute?["headers"] is null && lostRoute?["transport"] is null);

        // Hand-edited routes.json with a padded name: the draft trims the name on save,
        // so the merge must trim the stored name too or the sections would be dropped.
        var (svcPad, _, cfgPad) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgPad, "routes.json"),
            "{\"Proxy\":{\"Routes\":[{\"name\":\" anthropic \",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"headers\":{\"anthropic-version\":\"2023-06-01\"}," +
            "\"transport\":{\"enabled\":true,\"enforce\":\"observe\",\"graceDays\":7}}]}}");
        var padded = svcPad.ApplyRoutes(new List<RouteDraft>
        {
            new("anthropic", "/anthropic", "https://api.anthropic.com", "", null, 0, 0, null, null),
        });
        var paddedRoute = RouteAt(cfgPad);
        CheckTrue("route-rename: padded stored name keeps headers when draft omits them", () =>
            padded.Ok
            && paddedRoute?["name"]?.GetValue<string>() == "anthropic"
            && paddedRoute?["headers"]?["anthropic-version"]?.GetValue<string>() == "2023-06-01");
        CheckTrue("route-rename: padded stored name keeps transport when draft omits it", () =>
            paddedRoute?["transport"] is JsonObject pt && pt["enabled"]?.GetValue<bool>() == true);
    }

    // --------------------------------------------------------------
    // Route save preservation: a draft that omits optional sections must not erase
    // them from routes.json (the UI may not carry them; the server is the safety net).
    // --------------------------------------------------------------
    static void TestRouteSavePreserves()
    {
        var pin = string.Concat(Enumerable.Repeat("ab", 32));
        var seed =
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"headers\":{\"anthropic-version\":\"2023-06-01\"}," +
            "\"transport\":{\"enabled\":true,\"enforce\":\"block\",\"graceDays\":14,\"probeHours\":24," +
            "\"pins\":[\"" + pin + "\"]}}]}}";

        static RouteDraft Draft(RouteTransportDraft? transport = null, Dictionary<string, string>? headers = null)
            => new("anthropic", "/anthropic", "https://api.anthropic.com", "", null, 0, 0, headers, transport);

        static JsonObject? RouteAt(string cfg)
            => AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject root
               && root["Proxy"] is JsonObject proxy
               && proxy["Routes"] is JsonArray array
               && array.Count > 0
               && array[0] is JsonObject route
                ? route
                : null;

        void Seed(string cfg) => File.WriteAllText(Path.Combine(cfg, "routes.json"), seed);

        // 1) Draft without transport/headers: both nodes survive the save.
        var (svc, _, cfg) = MakeService(NewOptions());
        Seed(cfg);
        var saved = svc.ApplyRoutes(new List<RouteDraft> { Draft() });
        var route1 = RouteAt(cfg);
        CheckTrue("route-save: draft without optional sections saves", () => saved.Ok);
        CheckTrue("route-save: transport preserved when draft omits it", () =>
            route1?["transport"] is JsonObject t
            && t["enabled"]?.GetValue<bool>() == true
            && t["enforce"]?.GetValue<string>() == "block"
            && t["graceDays"]?.GetValue<int>() == 14
            && t["probeHours"]?.GetValue<int>() == 24);
        CheckTrue("route-save: headers preserved when draft omits them", () =>
            route1?["headers"] is JsonObject h
            && h["anthropic-version"]?.GetValue<string>() == "2023-06-01");

        // 2) Explicit empty headers clear the node; transport stays untouched.
        var (svc2, _, cfg2) = MakeService(NewOptions());
        Seed(cfg2);
        var cleared = svc2.ApplyRoutes(new List<RouteDraft>
        {
            Draft(headers: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)),
        });
        var route2 = RouteAt(cfg2);
        CheckTrue("route-save: explicit empty headers clears the node", () =>
            cleared.Ok && route2?["headers"] is JsonObject h2 && h2.Count == 0);
        CheckTrue("route-save: clearing headers keeps transport", () =>
            route2?["transport"] is JsonObject t2 && t2["enforce"]?.GetValue<string>() == "block");

        // 3) An edited transport replaces the node (probeHours=0 is omitted).
        var (svc3, _, cfg3) = MakeService(NewOptions());
        Seed(cfg3);
        var edited = svc3.ApplyRoutes(new List<RouteDraft>
        {
            Draft(new RouteTransportDraft(Enabled: false, Enforce: "observe", GraceDays: 3, ProbeHours: 0)),
        });
        var route3 = RouteAt(cfg3);
        CheckTrue("route-save: edited transport replaces the node", () =>
            edited.Ok
            && route3?["transport"] is JsonObject t3
            && t3["enabled"]?.GetValue<bool>() == false
            && t3["enforce"]?.GetValue<string>() == "observe"
            && t3["graceDays"]?.GetValue<int>() == 3
            && t3["probeHours"] is null);

        // 4) enabled=null writes no "enabled" key (the route inherits the global switch).
        var (svc4, _, cfg4) = MakeService(NewOptions());
        Seed(cfg4);
        var inherited = svc4.ApplyRoutes(new List<RouteDraft>
        {
            Draft(new RouteTransportDraft(Enabled: null, Enforce: "warn", GraceDays: 7)),
        });
        var route4 = RouteAt(cfg4);
        CheckTrue("route-save: enabled null is omitted (inherits global)", () =>
            inherited.Ok
            && route4?["transport"] is JsonObject t4
            && t4["enabled"] is null
            && t4["enforce"]?.GetValue<string>() == "warn");

        // 5) export -> import keeps the transport section (FromTransportOptions <-> ToObject).
        var exportOpts = NewOptions();
        exportOpts.Routes = new List<RouteOptions>
        {
            new()
            {
                Name = "anthropic",
                Prefix = "/anthropic",
                Upstream = "https://api.anthropic.com",
                KeyRef = "openai-main",
                Transport = new RouteTransportOptions
                {
                    Enabled = true,
                    Enforce = "block",
                    GraceDays = 21,
                    ProbeHours = 12,
                    TlsFloor = "1.3",
                    Pins = new List<string> { pin },
                    ExpectedIps = new List<string> { "10.0.0.0/8" },
                    PoolLifetimeMinutes = 30,
                },
            },
        };
        var (exportSvc, _, _) = MakeService(exportOpts);
        var exported = exportSvc.Export();
        var bundle = exported.Data as JsonObject;
        CheckTrue("route-save: export carries the transport section", () =>
            exported.Ok
            && bundle?["routes"] is JsonArray ex
            && ex[0]?["transport"] is JsonObject et
            && et["enforce"]?.GetValue<string>() == "block"
            && et["graceDays"]?.GetValue<int>() == 21
            && et["pins"] is JsonArray ep && ep.Count == 1 && ep[0]?.GetValue<string>() == pin
            && et["expectedIps"] is JsonArray ei && ei.Count == 1 && ei[0]?.GetValue<string>() == "10.0.0.0/8");

        var (importSvc, _, cfgImport) = MakeService(NewOptions());
        var imported = importSvc.Import(bundle!, "admin-primary-key");
        var routeImport = RouteAt(cfgImport);
        CheckTrue("route-save: import applies the exported bundle", () => imported.Ok);
        CheckTrue("route-save: export -> import keeps transport", () =>
            routeImport?["transport"] is JsonObject it
            && it["enabled"]?.GetValue<bool>() == true
            && it["enforce"]?.GetValue<string>() == "block"
            && it["graceDays"]?.GetValue<int>() == 21
            && it["probeHours"]?.GetValue<int>() == 12
            && it["tlsFloor"]?.GetValue<string>() == "1.3"
            && it["poolLifetimeMinutes"]?.GetValue<int>() == 30
            && it["pins"] is JsonArray ip && ip.Count == 1 && ip[0]?.GetValue<string>() == pin);

        // 6) A brand-new route (no match in the stored table) inherits nothing.
        var (svcNew, _, cfgNew) = MakeService(NewOptions());
        Seed(cfgNew);
        var addedNew = svcNew.ApplyRoutes(new List<RouteDraft>
        {
            new("brand-new", "/brand-new", "https://api.example.com", "", null, 0, 0, null, null),
        });
        var routeNew = RouteAt(cfgNew);
        CheckTrue("route-save: new route saves", () => addedNew.Ok);
        CheckTrue("route-save: new route does not inherit transport/headers", () =>
            routeNew?["name"]?.GetValue<string>() == "brand-new"
            && routeNew?["transport"] is null
            && routeNew?["headers"] is null);

        // 7) No routes.json yet: the save creates it and still writes no optional sections.
        var (svcNoFile, _, cfgNoFile) = MakeService(NewOptions());
        var created = svcNoFile.ApplyRoutes(new List<RouteDraft> { Draft() });
        CheckTrue("route-save: missing routes.json is created", () =>
            created.Ok && File.Exists(Path.Combine(cfgNoFile, "routes.json")));
        CheckTrue("route-save: missing routes.json yields no transport/headers", () =>
            RouteAt(cfgNoFile)?["transport"] is null && RouteAt(cfgNoFile)?["headers"] is null);
    }

    // --------------------------------------------------------------
    // forwardClientHeaders (v2.9.0): validator rules (reserved/empty are errors,
    // x-request-id and duplicates are warnings - the kernel dedupes), the JSON round-trip
    // (draft -> routes.json -> GET) and the merge preservation (null list keeps the stored
    // node, explicit empty list clears it).
    // --------------------------------------------------------------
    static void TestRouteForwardClientHeaders()
    {
        var known = new HashSet<string>(StringComparer.Ordinal) { "ref-a" };
        var configured = new HashSet<string>(StringComparer.Ordinal) { "ref-a" };

        RouteDraft Make(List<string>? fwd = null)
            => new("fwd", "/fwd", "https://api.example.com", "", null, 0, 0, null, null, fwd);

        // Validator: empty and reserved names are errors; x-request-id and duplicates warn.
        RouteValidator.Validate(new[] { Make(fwd: new List<string> { "" }) }, known, out var emptyErrors, out _, configured);
        CheckTrue("fwd-val: empty name is an error", () =>
            emptyErrors.Any(e => e.Contains("must not be empty", StringComparison.OrdinalIgnoreCase)));

        RouteValidator.Validate(new[] { Make(fwd: new List<string> { "Authorization" }) }, known, out var reservedErrors, out _, configured);
        CheckTrue("fwd-val: reserved name is an error", () =>
            reservedErrors.Any(e => e.Contains("reserved", StringComparison.OrdinalIgnoreCase)));

        RouteValidator.Validate(new[] { Make(fwd: new List<string> { "x-request-id" }) }, known, out var ridErrors, out var ridWarnings, configured);
        CheckTrue("fwd-val: x-request-id warns, not an error", () =>
            ridErrors.Count == 0 && ridWarnings.Any(w => w.Contains("x-request-id", StringComparison.OrdinalIgnoreCase)));

        RouteValidator.Validate(new[] { Make(fwd: new List<string> { "anthropic-beta", "anthropic-beta", "X-Tenant" }) }, known, out var fwdErrors, out var fwdWarnings, configured);
        CheckTrue("fwd-val: valid names not errors; duplicates warn", () =>
            fwdErrors.Count == 0
            && fwdWarnings.Any(w => w.Contains("listed more than once", StringComparison.OrdinalIgnoreCase)));

        static JsonObject? RouteAt(string cfg)
            => AtomicJsonWriter.Load(Path.Combine(cfg, "routes.json")) is JsonObject root
               && root["Proxy"] is JsonObject proxy
               && proxy["Routes"] is JsonArray array
               && array.Count > 0
               && array[0] is JsonObject route
                ? route
                : null;

        // Round-trip: a draft with the list writes "forwardClientHeaders" to routes.json.
        var (svc, _, cfg) = MakeService(NewOptions());
        var draft = new RouteDraft("anthropic", "/anthropic", "https://api.anthropic.com", "", null, 0, 0,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["anthropic-version"] = "2023-06-01" },
            null,
            new List<string> { "anthropic-beta" });
        var saved = svc.ApplyRoutes(new List<RouteDraft> { draft });
        var savedRoute = RouteAt(cfg);
        CheckTrue("fwd-save: draft with list writes the array", () =>
            saved.Ok
            && savedRoute?["forwardClientHeaders"] is JsonArray fa
            && fa.Count == 1
            && fa[0]?.GetValue<string>() == "anthropic-beta");

        // GET shape: the array is always present; empty when the route has none.
        var get = RouteDraftJson.ToAdminJson(draft);
        CheckTrue("fwd-get: array is always present with the names", () =>
            get["forwardClientHeaders"] is JsonArray ga && ga.Count == 1 && ga[0]?.GetValue<string>() == "anthropic-beta");

        var plainDraft = RouteDraftJson.FromRouteOptions(new RouteOptions
        {
            Name = "openai",
            Prefix = "/openai",
            Upstream = "https://api.openai.com",
            KeyRef = "openai-main",
        });
        var plainJson = RouteDraftJson.ToAdminJson(plainDraft);
        CheckTrue("fwd-get: route without the field yields an empty array", () =>
            plainJson["forwardClientHeaders"] is JsonArray pa && pa.Count == 0);

        // GET -> PUT round-trip: reading a stored list and saving it again keeps it.
        var (svcRt, _, cfgRt) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgRt, "routes.json"),
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"forwardClientHeaders\":[\"anthropic-beta\"]}]}}");
        var fromDisk = RouteDraftJson.FromRouteOptions(ConfigFileReader.ReadRoutes(cfgRt)![0]);
        var rtSaved = svcRt.ApplyRoutes(new List<RouteDraft> { fromDisk });
        var rtRoute = RouteAt(cfgRt);
        CheckTrue("fwd-roundtrip: GET -> PUT keeps the list", () =>
            rtSaved.Ok
            && rtRoute?["forwardClientHeaders"] is JsonArray rta
            && rta.Count == 1
            && rta[0]?.GetValue<string>() == "anthropic-beta");

        // Merge preservation: a draft with ForwardClientHeaders = null must NOT erase the
        // stored list; an explicit empty list clears it.
        var seed =
            "{\"Proxy\":{\"Routes\":[{\"name\":\"anthropic\",\"prefix\":\"/anthropic\"," +
            "\"upstream\":\"https://api.anthropic.com\",\"keyRef\":\"\",\"allowedPaths\":[]," +
            "\"headers\":{\"anthropic-version\":\"2023-06-01\"}," +
            "\"forwardClientHeaders\":[\"anthropic-beta\"]}]}}";

        var (svcKeep, _, cfgKeep) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgKeep, "routes.json"), seed);
        var kept = svcKeep.ApplyRoutes(new List<RouteDraft>
        {
            new("anthropic", "/anthropic", "https://api.anthropic.com", "", null, 0, 0, null, null, null),
        });
        var keptRoute = RouteAt(cfgKeep);
        CheckTrue("fwd-save: null list preserves the stored list", () =>
            kept.Ok
            && keptRoute?["forwardClientHeaders"] is JsonArray ka
            && ka.Count == 1
            && ka[0]?.GetValue<string>() == "anthropic-beta");

        var (svcClear, _, cfgClear) = MakeService(NewOptions());
        File.WriteAllText(Path.Combine(cfgClear, "routes.json"), seed);
        var cleared = svcClear.ApplyRoutes(new List<RouteDraft>
        {
            new("anthropic", "/anthropic", "https://api.anthropic.com", "", null, 0, 0, null, null, new List<string>()),
        });
        var clearedRoute = RouteAt(cfgClear);
        CheckTrue("fwd-save: explicit empty list clears the stored list", () =>
            cleared.Ok
            && clearedRoute?["forwardClientHeaders"] is JsonArray cl && cl.Count == 0);
    }

    static void TestAttestationAdmin()
    {
        var adminKey = "admin-primary-key";
        var root = TempRoot();
        var paths = new DashboardPaths(root, root, Path.Combine(root, "data"));
        var backups = new ConfigBackup(paths);
        var opts = NewOptions();
        var store = new TransportStore();
        var baseline = new BaselineStore(paths);
        var monitor = new TestOptionsMonitor<ProxyOptions>(opts);
        var provider = new TransportPolicyProvider(monitor);
        var drift = new DriftStore();
        var learned = new LearnedPinStore(paths);
        var recorder = new AttestationRecorder(provider, learned, drift, store, baseline,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AttestationRecorder>.Instance);
        var probe = new EndpointProbe(provider, recorder,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<EndpointProbe>.Instance);
        var svc = new DashboardAdminService(
            monitor, paths, backups, new ReloadConfirmer(backups),
            new KeyMetaStore(paths), new AuditLog(paths), new ActivityStore(),
            new FakeEventLogStore(), new DetectionStore(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<DashboardAdminService>.Instance,
            drift, learned, probe, baseline);

        var hex = string.Concat(Enumerable.Repeat("ab", 32));
        var b64 = B64UrlOfHex(hex);

        // Every write action re-checks the primary local key.
        var noAuth = svc.AcceptAttestationPin("openai", b64, null);
        CheckTrue("attestation-admin: accept requires admin key", () => !noAuth.Ok && noAuth.ErrorType == AdminResult.TypeAuthentication);
        var wrong = svc.AcceptAttestationPin("openai", b64, "wrong-key");
        CheckTrue("attestation-admin: accept wrong key rejected", () => !wrong.Ok && wrong.ErrorType == AdminResult.TypeAuthentication);

        // Unknown route -> not found; bad SPKI -> validation.
        var unknown = svc.AcceptAttestationPin("no-such-route", b64, adminKey);
        CheckTrue("attestation-admin: unknown route not found", () => !unknown.Ok && unknown.ErrorType == AdminResult.TypeNotFound);
        var badSpki = svc.AcceptAttestationPin("openai", "not-a-pin", adminKey);
        CheckTrue("attestation-admin: bad spki rejected", () => !badSpki.Ok && badSpki.ErrorType == AdminResult.TypeValidation);

        // Valid accept persists (pins.json) and audits.
        var accepted = svc.AcceptAttestationPin("openai", b64, adminKey);
        CheckTrue("attestation-admin: accept ok", () => accepted.Ok
            && learned.GetForRoute("openai") is { Count: 1 } p && p[0] == b64);
        CheckTrue("attestation-admin: accept audited", () =>
            File.ReadAllText(Path.Combine(root, "data", "audit.log")).Contains("attestation.pin.accept", StringComparison.Ordinal));
        var dup = svc.AcceptAttestationPin("openai", b64, adminKey);
        CheckTrue("attestation-admin: duplicate accept reported", () => dup.Ok && dup.Message.Contains("already pinned", StringComparison.Ordinal));

        // Accept with no SPKI = the latest observed endpoint from the durable baseline.
        var second = B64UrlOfHex(string.Concat(Enumerable.Repeat("cd", 32)));
        baseline.Record(new EndpointIdentity(
            "openai", "api.openai.com", "93.184.216.34", 443, second, "certshatest",
            "CN=api.openai.com", DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(30),
            "TLS 1.3", "TLS_AES_128_GCM_SHA256", null, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(-1), "learn"));
        var acceptedDefault = svc.AcceptAttestationPin("openai", null, adminKey);
        CheckTrue("attestation-admin: default pin from baseline", () => acceptedDefault.Ok && learned.GetForRoute("openai").Contains(second));

        // Learn now: an unknown route cannot be probed.
        var learnUnknown = svc.LearnAttestationNowAsync("no-such-route", adminKey).GetAwaiter().GetResult();
        CheckTrue("attestation-admin: learn unknown route fails", () => !learnUnknown.Ok && learnUnknown.ErrorType == AdminResult.TypeInternal);

        // Clear pins: route-scoped then global.
        var clearedRoute = svc.ClearAttestationPins("openai", adminKey);
        CheckTrue("attestation-admin: clear route pins ok", () => clearedRoute.Ok && learned.GetForRoute("openai").Count == 0);
        var clearedAll = svc.ClearAttestationPins(null, adminKey);
        CheckTrue("attestation-admin: clear all pins ok", () => clearedAll.Ok && learned.GetRoutes().Count == 0);

        // Clear drift (destructive, audited).
        drift.TryAlert("openai", "10.0.0.1", "spki-mismatch", "high", DateTimeOffset.UtcNow);
        CheckTrue("attestation-admin: drift seeded", () => drift.Count == 1);
        var clearedDrift = svc.ClearAttestationDrift(adminKey);
        CheckTrue("attestation-admin: clear drift ok", () => clearedDrift.Ok && drift.Count == 0);
        CheckTrue("attestation-admin: clear drift audited", () =>
            File.ReadAllText(Path.Combine(root, "data", "audit.log")).Contains("attestation.drift.clear", StringComparison.Ordinal));
    }
}

/// <summary>Minimal IOptionsMonitor implementation for the harness (no host DI).</summary>
sealed class TestOptionsMonitor<T> : IOptionsMonitor<T>
{
    private readonly T _value;

    public TestOptionsMonitor(T value) => _value = value;

    public T CurrentValue => _value;

    public T Get(string? name) => _value;

    public IDisposable? OnChange(Action<T, string?> listener) => null;
}

/// <summary>
/// Test seam over ReloadConfirmer: Confirm fails for the given file names (all of them
/// when none are provided), as if the just-written file did not reload. Records which
/// files were confirmed, so tests can prove what an operation never touched
/// (rollback scope) and in which order confirms were attempted.
/// </summary>
sealed class FailingConfirmer : ReloadConfirmer
{
    public readonly List<string> Confirmed = new();
    private readonly HashSet<string>? _failThese;

    public FailingConfirmer(ConfigBackup backups, params string[] failThese) : base(backups)
    {
        _failThese = failThese.Length == 0 ? null : new HashSet<string>(failThese, StringComparer.Ordinal);
    }

    public override bool Confirm(string configDir, string fileName, Func<JsonNode, bool> isValid)
    {
        Confirmed.Add(fileName);
        if (_failThese is null || _failThese.Contains(fileName))
        {
            return false;
        }

        return base.Confirm(configDir, fileName, isValid);
    }
}

/// <summary>
/// Test seam over ConfigBackup: records every Restore call (fileName), so tests can
/// verify the rollback restores touched files in reverse write order. Backup/LatestBackup
/// behave normally - only the restore is observed.
/// </summary>
sealed class RecordingBackup : ConfigBackup
{
    public readonly List<string> Restored = new();

    public RecordingBackup(DashboardPaths paths) : base(paths)
    {
    }

    public override void Restore(string configDir, string fileName, string bakPath)
    {
        Restored.Add(fileName);
        base.Restore(configDir, fileName, bakPath);
    }
}

/// <summary>
/// Test seam over ConfigBackup: a backup exists but Restore always throws, simulating a
/// config file locked by another process. Lets ReloadConfirmer's RestoreFailed state be
/// exercised (item: "backup found but restore failed").
/// </summary>
sealed class FailingRestorer : ConfigBackup
{
    public readonly List<string> Attempted = new();

    public FailingRestorer(DashboardPaths paths) : base(paths)
    {
    }

    public override void Restore(string configDir, string fileName, string bakPath)
    {
        Attempted.Add(fileName);
        throw new IOException("simulated locked config file");
    }
}

/// <summary>
/// In-memory IEventLogStore fake: never touches the machine's real Windows Event Log.
/// Lets the log-clearing tests drive exists/count/clear outcomes deterministically.
/// </summary>
sealed class FakeEventLogStore : IEventLogStore
{
    public bool ExistsResult { get; set; }
    public int CountResult { get; set; }
    public bool ThrowOnCount { get; set; }
    public bool ThrowOnClear { get; set; }

    /// <summary>When set, Clear throws this instance instead of the generic simulated failure.</summary>
    public Exception? ClearException { get; set; }
    public int ExistsCalls { get; private set; }
    public int ClearCalls { get; private set; }
    public string? LastClearedLog { get; private set; }

    public bool Exists(string logName)
    {
        ExistsCalls++;
        return ExistsResult;
    }

    public int Count(string logName)
        => ThrowOnCount ? throw new InvalidOperationException("simulated count failure") : CountResult;

    public void Clear(string logName)
    {
        ClearCalls++;
        LastClearedLog = logName;
        if (ClearException is not null)
        {
            throw ClearException;
        }

        if (ThrowOnClear)
        {
            throw new InvalidOperationException("simulated event log failure");
        }
    }
}

/// <summary>
/// ILogger fake whose LogWarning throws, mirroring the production hazard: the only
/// logging provider is the Event Log being cleared, and EventLog.WriteEntry throws
/// when the log is full, removed or its source unregistered. All other levels no-op.
/// </summary>
sealed class ThrowingLogger : ILogger<DashboardAdminService>
{
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        if (logLevel == LogLevel.Warning)
        {
            throw new InvalidOperationException("logger down");
        }
    }
}

/// <summary>No-op scope returned by <see cref="ThrowingLogger"/>.</summary>
sealed class NullScope : IDisposable
{
    public static readonly NullScope Instance = new();

    public void Dispose()
    {
    }
}
