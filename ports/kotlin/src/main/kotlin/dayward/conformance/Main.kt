package dayward.conformance

import java.io.File
import dayward.internal.*

fun main(args: Array<String>) {
    // An explicit argument wins, then DAYWARD_VECTORS, then Spec/vectors found from the working directory.
    val vectorsDir = when {
        args.isNotEmpty() -> File(args[0])
        !System.getenv("DAYWARD_VECTORS").isNullOrEmpty() -> File(System.getenv("DAYWARD_VECTORS"))
        else -> defaultVectorsDir()
    }
    if (!vectorsDir.isDirectory) {
        System.err.println("vectors directory not found: $vectorsDir")
        System.err.println("pass the path explicitly: dayward.conformance.MainKt <path-to-Spec/vectors>")
        System.exit(2)
    }
    runWithDir(vectorsDir)
}

fun runWithDir(dir: File) {
    println("vectors: $dir")
    runSecurityRegressions()
    println("security regressions: passed")
    val sets = loadSets(dir)
    println("loaded ${sets.size} sets, total ${sets.sumOf { it.cases.size }} cases")
    val results = mutableListOf<SetResult>()
    for (set in sets.sortedBy { it.name }) {
        val handler = HANDLERS[set.name]
        val res = runSet(set, handler)
        results.add(res)
    }
    var exitCode = printSummary(results)
    // Per-set counts and the digest are pinned in Spec/vector_manifest.json; any difference fails
    // the gate until it is re-pinned on purpose (python3 tools/interop/pin_vectors.py).
    for (error in manifestErrors) println("COVERAGE FAILURE: $error")
    if (manifestErrors.isNotEmpty()) exitCode = 1
    else println("vector manifest: ${sets.size} sets and the vectors digest match the pins")
    // Also print TOTAL line in alternative format like Python for easy parsing
    val totalPassed = results.sumOf { it.passed }
    val totalFailed = results.sumOf { it.failed }
    val totalSkipped = results.sumOf { it.skipped }
    println("\nTOTAL  $totalPassed passed   $totalFailed failed   $totalSkipped skipped")
    // The counts are derived from the run, never hardcoded.
    val totalVectors = results.sumOf { it.passed + it.failed + it.skipped }
    val skippedSets = results.filter { it.skipped > 0 && it.passed == 0 && it.failed == 0 }
        .joinToString(", ") { "${it.set} ${it.skipped}" }
    println(
        "Vector counts: total=$totalVectors scope=${totalPassed + totalFailed}" +
            if (skippedSets.isEmpty()) "" else " (out of scope: $skippedSets)"
    )
    // Whether a declared-unsupported set counts as a pass is decided by printSummary's exit
    // code, not here.
    println("DAYWARD_RECEIPT " + canonicalize(jsonObjectOf(
        "schema" to "dayward-conformance-gate/v1", "language" to "kotlin", "profile" to "full", "scope" to "profile",
        "ok" to (exitCode == 0), "full_conformance" to (exitCode == 0), "application_readiness" to "not_assessed",
        "vectors_sha256" to vectorsSha256,
        "totals" to jsonObjectOf("total" to totalVectors, "passed" to totalPassed, "failed" to totalFailed, "unrun" to totalSkipped))))
    System.exit(exitCode)
}
