package dayward.conformance

import dayward.DaywardError
import dayward.internal.*
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

data class VectorSet(val name: String, val specVersion: String, val description: String, val cases: List<JsonObject>, val raw: JsonObject)
data class CaseResult(val setName: String, val caseName: String, val status: String, val detail: String = "")

enum class OutcomeKind { PASS, FAIL, SKIP }
data class Outcome(val kind: OutcomeKind, val note: String = "")
fun pass(note: String = "") = Outcome(OutcomeKind.PASS, note)
fun fail(note: String) = Outcome(OutcomeKind.FAIL, note)
fun skip(note: String) = Outcome(OutcomeKind.SKIP, note)

typealias CaseHandler = (caseObj: JsonObject, set: VectorSet) -> Outcome

fun loadSets(dir: File = defaultVectorsDir()): List<VectorSet> {
    val files = dir.listFiles { f -> f.name.endsWith(".json") }?.sortedBy { it.name } ?: emptyList()
    val sets = files.map { f ->
        val text = f.readText(Charsets.UTF_8)
        val root = parseJson(text) as JsonObject
        val name = requireString(root, "vector_set")
        val specVersion = (root.map["spec_version"] as? JsonString)?.value ?: "0.1"
        val description = (root.map["description"] as? JsonString)?.value ?: ""
        val casesRaw = root.map["cases"] as? JsonArray ?: JsonArray(emptyList())
        val cases = casesRaw.list.map { asObject(it) }
        VectorSet(name, specVersion, description, cases, root)
    }
    validateInventory(sets)
    val digest = java.security.MessageDigest.getInstance("SHA-256")
    for (file in files) for (part in listOf(file.name.toByteArray(Charsets.UTF_8), file.readBytes())) {
        digest.update(java.nio.ByteBuffer.allocate(8).putLong(part.size.toLong()).array())
        digest.update(part)
    }
    vectorsSha256 = digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
    manifestErrors = checkManifest(sets, vectorsSha256, manifestFile(dir))
    return sets
}
var vectorsSha256 = ""
/** Differences from Spec/vector_manifest.json found by the last `loadSets`; empty when pinned. */
var manifestErrors: List<String> = emptyList()

/** \$DAYWARD_VECTOR_MANIFEST, else `vector_manifest.json` next to the vectors directory. */
fun manifestFile(dir: File): File =
    System.getenv("DAYWARD_VECTOR_MANIFEST")?.let { File(it) } ?: File(dir.absoluteFile.parentFile, "vector_manifest.json")

/** Compares every set's case count and the vectors digest with the pinned manifest. */
fun checkManifest(sets: List<VectorSet>, digest: String, file: File): List<String> {
    val manifest = try { parseJson(file.readText(Charsets.UTF_8)) as JsonObject } catch (e: Exception) {
        return listOf("vector manifest missing or unreadable")
    }
    val errors = mutableListOf<String>()
    val pinned = (manifest.map["sets"] as? JsonObject)?.map ?: emptyMap()
    if (pinned.keys != sets.map { it.name }.toSet()) {
        errors.add("vector sets differ from the pinned manifest")
    } else {
        for (set in sets) {
            val count = (pinned[set.name] as? JsonNumber)?.bd?.toInt()
            if (count != set.cases.size) errors.add("${set.name}: ${set.cases.size} cases, manifest pins $count")
        }
    }
    if ((manifest.map["vectors_sha256"] as? JsonString)?.value != digest) errors.add("vectors_sha256 differs from the pinned manifest")
    return errors
}
fun validateInventory(sets: List<VectorSet>) {
    val required = setOf("did_key","pair_id","jws","wire_encoding","envelope","key_confirmation","links","relay_http","one_scan","one_scan_receipt","timestamps","mailbox_address","pair_secret","pq_carrier","pq_keys")
    val names = sets.map { it.name }
    require(names.toSet().size == names.size && names.none { it.isEmpty() } && names.containsAll(required)) { "incomplete or duplicate inventory" }
    for (set in sets) {
        val cases = set.cases.map { requireString(it,"name") }
        require(cases.isNotEmpty() && cases.none { it.isEmpty() } && cases.toSet().size == cases.size) { "invalid case inventory" }
    }
}

/// Locate `Spec/vectors` by walking up from the working directory.
///
/// Run the harness from anywhere inside a checkout and it finds the vectors.
fun defaultVectorsDir(): File {
    val relative = listOf("Spec/vectors", "../Spec/vectors", "../../Spec/vectors")
    for (c in relative) {
        val f = File(c)
        if (f.isDirectory) return f
    }
    var cur: File? = File(".").absoluteFile
    repeat(10) {
        val here = cur ?: return@repeat
        val cand = File(here, "Spec/vectors")
        if (cand.isDirectory) return cand
        cur = here.parentFile
    }
    return File("Spec/vectors")
}

fun score(caseObj: JsonObject, body: () -> Unit): Outcome {
    val expected = (caseObj.map["expected"] as? JsonString)?.value ?: "accept"
    var threw: Throwable? = null
    var didThrow = false
    try { body() } catch (e: Throwable) { didThrow = true; threw = e }
    if (expected == "accept") {
        if (!didThrow) return pass()
        val code = (threw as? DaywardError)?.code ?: "<untyped>"
        val msg = threw?.message ?: ""
        return fail("expected accept, rejected with $code ($msg)")
    } else {
        if (!didThrow) return fail("expected reject (${(caseObj.map["reason"] as? JsonString)?.value ?: "unspecified"}), but it was ACCEPTED")
        val err = threw as? DaywardError ?: return fail("rejected, but not with a typed protocol error: ${threw?.message}")
        val reason = (caseObj.map["reason"] as? JsonString)?.value
        val advisory = (caseObj.map["reason_advisory"] as? JsonBool)?.value ?: false
        if (reason == null) return pass("rejected with ${err.code}")
        if (advisory) {
            return if (err.code == reason) pass() else pass("advisory reason differs: vector says $reason, we say ${err.code}")
        }
        if (err.code != reason) return fail("rejected with ${err.code}, vector requires $reason")
        return pass()
    }
}

fun expect(condition: Boolean, note: String) { if (!condition) throw DaywardError("conformance_mismatch", note) }
fun expectEqual(actual: Any?, wanted: Any?, what: String) {
    if (actual != wanted) throw DaywardError("conformance_mismatch", "$what\n  expected: $wanted\n  actual:   $actual")
}

data class SetResult(val set: String, val passed: Int, val failed: Int, val skipped: Int)

fun runSet(set: VectorSet, handler: CaseHandler?): SetResult {
    val total = set.cases.size
    println("\n── ${set.name} ($total cases)")
    if (handler == null) {
        // Check declared unsupported
        if (set.name in declaredUnsupported) {
            val reason = declaredUnsupported[set.name]!!
            println("   SKIPPED SET (declared unsupported: $reason) — all $total cases unrun")
            for (c in set.cases) {
                val name = (c.map["name"] as? JsonString)?.value ?: "<unnamed>"
                println("   skip $name")
            }
            return SetResult(set.name, 0, 0, total)
        }
        println("   SKIPPED SET — no handler registered; all $total cases unrun")
        for (c in set.cases) {
            val name = (c.map["name"] as? JsonString)?.value ?: "<unnamed>"
            println("   skip $name")
        }
        return SetResult(set.name, 0, 0, total)
    }
    var passed = 0; var failed = 0; var skipped = 0
    for (caseObj in set.cases) {
        val name = (caseObj.map["name"] as? JsonString)?.value ?: "<unnamed>"
        val outcome = try { handler(caseObj, set) } catch (e: Throwable) { fail("handler threw: ${e::class.simpleName}: ${e.message}") }
        when (outcome.kind) {
            OutcomeKind.PASS -> { passed++; val n = if (outcome.note.isNotEmpty()) "  — ${outcome.note}" else ""; println("   pass $name$n") }
            OutcomeKind.FAIL -> { failed++; println("   FAIL $name\n        ${outcome.note}") }
            OutcomeKind.SKIP -> { skipped++; println("   skip $name  — ${outcome.note}") }
        }
    }
    return SetResult(set.name, passed, failed, skipped)
}

val declaredUnsupported: Map<String, String> = emptyMap()

fun printSummary(results: List<SetResult>): Int {
    val width = results.maxOfOrNull { it.set.length } ?: 5
    println("\n════ summary ════")
    var p = 0; var f = 0; var s = 0
    for (r in results) {
        p += r.passed; f += r.failed; s += r.skipped
        val bits = "${r.passed.toString().padStart(3)} passed   ${r.failed.toString().padStart(3)} failed   ${r.skipped.toString().padStart(3)} skipped"
        println("  ${r.set.padEnd(width)}   $bits")
    }
    println("  ${"TOTAL".padEnd(width)}   ${p.toString().padStart(3)} passed   ${f.toString().padStart(3)} failed   ${s.toString().padStart(3)} skipped")
    // Print declared unsupported note
    val skippedSets = results.filter { it.skipped > 0 && it.passed == 0 && it.failed == 0 }.map { it.set }
    if (skippedSets.isNotEmpty()) println("\nSETS SKIPPED ENTIRELY: ${skippedSets.joinToString(", ")}")
    return if (f == 0 && s == 0 && results.isNotEmpty()) 0 else 1
}
