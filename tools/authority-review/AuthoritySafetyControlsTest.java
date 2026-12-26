package com.rustcraft.authority;

import com.rustcraft.bridge.capture.PacketAuthorityExperiment;

import java.io.File;
import java.io.FileWriter;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class AuthoritySafetyControlsTest {

    private static void assertEquals(long expected, long actual, String msg) {
        if (expected != actual) {
            throw new AssertionError(msg + " - expected: " + expected + ", actual: " + actual);
        }
    }

    private static void assertTrue(boolean condition, String msg) {
        if (!condition) {
            throw new AssertionError(msg + " - expected true, was false");
        }
    }

    private static void assertFalse(boolean condition, String msg) {
        if (condition) {
            throw new AssertionError(msg + " - expected false, was true");
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== Running RustCraft Authority Safety Controls Test Suite ===");

        // Test 1: Default Authority OFF
        testDefaultOff();

        // Test 2: Closure Receipt Verification (Valid & Invalid Cases)
        testReceiptVerification();

        // Test 3: Cap Enforcement
        testCapEnforcement();

        // Test 4: Scope Lockdown (Filter, Dimension, TE, High-State)
        testScopeGates();

        // Test 5: Session Admission Check
        testSessionAdmissionGate();

        // Test 6: Production Authority Invariant
        testProductionAuthorityInvariant();

        // Test 7: Receipt Emission
        testReceiptEmission();

        System.out.println("ALL AUTHORITY SAFETY CONTROL TESTS PASSED SUCCESSFULLY!");
    }

    private static void testDefaultOff() {
        System.out.println("--> Test 1: Default Authority OFF");
        PacketAuthorityExperiment.resetForTesting(false, 64);
        assertFalse(PacketAuthorityExperiment.enabled(), "Default authority must be false");
        boolean handled = PacketAuthorityExperiment.tryAuthority(null, null, null, 0xFFFF);
        assertFalse(handled, "When disabled, tryAuthority must return false immediately");
        assertEquals(0, PacketAuthorityExperiment.RUST_SELECTED.get(), "Rust selected must be 0");
    }

    private static String repeat(char value, int count) {
        StringBuilder out = new StringBuilder(count);
        for (int i = 0; i < count; i++) out.append(value);
        return out.toString();
    }

    private static String validClosureReceipt() {
        return "{\n"
                + "  \"schema\": \"RUSTCRAFT_AUTHORITY_REVIEW_INPUT_RECEIPT_V1\",\n"
                + "  \"timestamp_utc\": \"2026-12-26T00:00:00Z\",\n"
                + "  \"commit_sha\": \"" + repeat('a', 40) + "\",\n"
                + "  \"closure_campaign_receipt_sha256\": \"" + repeat('b', 64) + "\",\n"
                + "  \"canonical_profile_sha256\": \"" + repeat('c', 64) + "\",\n"
                + "  \"campaign_jar_sha256\": \"" + repeat('d', 64) + "\",\n"
                + "  \"closure_verdict\": \"CLOSED\",\n"
                + "  \"closure_state\": \"LIVE_SHADOW_CLOSED\",\n"
                + "  \"production_authority\": false,\n"
                + "  \"metrics\": {\n"
                + "    \"denominator\": 2000, \"compare_pass\": 2000, \"compare_mismatch\": 0,\n"
                + "    \"observed\": 2000, \"dropped\": 0, \"drop_rate\": 0.0,\n"
                + "    \"excluded\": 0, \"exclusion_rate\": 0.0,\n"
                + "    \"io_origin_comparisons\": 200, \"distinct_incarnations\": 300,\n"
                + "    \"reload_cycles\": 20, \"disqualified\": 0, \"infra_failures\": 0,\n"
                + "    \"rcnsnap02_comparisons\": 2000\n"
                + "  },\n"
                + "  \"sessions\": [\n"
                + "    {\"session\":1,\"process_id\":\"process-a\",\"session_id\":\"session-a\","
                + "\"pass\":1000,\"mismatch\":0,\"dropped\":0,\"excluded\":0,\"observed\":1000,"
                + "\"io_origin\":100,\"identities\":150,\"reload_cycles\":10,\"rcnsnap02\":1000},\n"
                + "    {\"session\":2,\"process_id\":\"process-b\",\"session_id\":\"session-b\","
                + "\"pass\":1000,\"mismatch\":0,\"dropped\":0,\"excluded\":0,\"observed\":1000,"
                + "\"io_origin\":100,\"identities\":150,\"reload_cycles\":10,\"rcnsnap02\":1000}\n"
                + "  ],\n"
                + "  \"gate_status\": \"READY_FOR_BOUNDED_AUTHORITY_EXPERIMENT\"\n"
                + "}\n";
    }

    private static String fileSha256(File file) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath()));
        StringBuilder out = new StringBuilder(64);
        for (byte value : digest) out.append(String.format("%02x", value & 0xff));
        return out.toString();
    }

    private static void writeReceipt(File file, String content) throws Exception {
        Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
    }

    private static void pinReceipt(File file) throws Exception {
        System.setProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT_SHA256, fileSha256(file));
    }

    private static void testReceiptVerification() throws Exception {
        System.out.println("--> Test 2: Strict Closure Receipt Binding");
        File tempReceipt = File.createTempFile("closure-test-", ".json");
        try {
            System.setProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT, tempReceipt.getAbsolutePath());

            // Missing input receipt is always a hard rejection.
            tempReceipt.delete();
            PacketAuthorityExperiment.resetForTesting(true, 64);
            System.setProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT_SHA256, repeat('0', 64));
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Missing receipt must fail verification");

            // A present file without an independently supplied SHA-256 pin is rejected.
            writeReceipt(tempReceipt, validClosureReceipt());
            PacketAuthorityExperiment.resetForTesting(true, 64);
            System.clearProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT_SHA256);
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Missing receipt pin must fail verification");

            // Wrong pin and post-pin tampering are separately rejected.
            PacketAuthorityExperiment.resetForTesting(true, 64);
            System.setProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT_SHA256, repeat('0', 64));
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Incorrect receipt pin must fail verification");

            PacketAuthorityExperiment.resetForTesting(true, 64);
            pinReceipt(tempReceipt);
            writeReceipt(tempReceipt, validClosureReceipt().replace("READY_FOR_BOUNDED", "NOT_READY_FOR_BOUNDED"));
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Receipt modified after pinning must fail verification");

            // A re-pinned but internally inconsistent receipt must still fail semantic validation.
            String invalidMetrics = validClosureReceipt().replace("\"denominator\": 2000", "\"denominator\": 1999");
            writeReceipt(tempReceipt, invalidMetrics);
            PacketAuthorityExperiment.resetForTesting(true, 64);
            pinReceipt(tempReceipt);
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Inconsistent aggregate metrics must fail verification");

            // Duplicate JSON keys are rejected rather than being resolved last-wins.
            String duplicateKey = validClosureReceipt().replace("\"closure_verdict\": \"CLOSED\",",
                    "\"closure_verdict\": \"CLOSED\",\n  \"closure_verdict\": \"CLOSED\",");
            writeReceipt(tempReceipt, duplicateKey);
            PacketAuthorityExperiment.resetForTesting(true, 64);
            pinReceipt(tempReceipt);
            assertFalse(PacketAuthorityExperiment.verifyClosureReceipt(), "Duplicate JSON keys must fail verification");

            writeReceipt(tempReceipt, validClosureReceipt());
            PacketAuthorityExperiment.resetForTesting(true, 64);
            pinReceipt(tempReceipt);
            assertTrue(PacketAuthorityExperiment.verifyClosureReceipt(), "Valid pinned closure receipt must pass");
        } finally {
            System.clearProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT);
            System.clearProperty(PacketAuthorityExperiment.PROPERTY_RECEIPT_SHA256);
            tempReceipt.delete();
        }
    }

    private static void testCapEnforcement() {
        System.out.println("--> Test 3: Cap Enforcement");
        PacketAuthorityExperiment.resetForTesting(true, 3);
        PacketAuthorityExperiment.setReceiptVerifiedForTesting(true);

        assertEquals(3, PacketAuthorityExperiment.cap(), "Cap must be 3");

        // Simulate reaching cap
        PacketAuthorityExperiment.RUST_SELECTED.set(3);
        boolean handled = PacketAuthorityExperiment.tryAuthority(null, null, null, 0xFFFF);
        assertFalse(handled, "Exhausted cap must return false");
        assertEquals(1, PacketAuthorityExperiment.CAP_EXHAUSTED.get(), "Cap exhausted counter must be 1");
        assertEquals(1, PacketAuthorityExperiment.JAVA_SELECTED.get(), "Java fallback must be selected");
    }

    private static void testScopeGates() {
        System.out.println("--> Test 4: Scope Lockdown (Filter)");
        PacketAuthorityExperiment.resetForTesting(true, 64);
        PacketAuthorityExperiment.setReceiptVerifiedForTesting(true);

        // Filter not 0xFFFF
        boolean handled = PacketAuthorityExperiment.tryAuthority(null, null, null, 0x00FF);
        assertFalse(handled, "Partial filter must be rejected");
        assertEquals(1, PacketAuthorityExperiment.EXCLUDED_FILTER.get(), "Filter excluded count must be 1");
        assertEquals(1, PacketAuthorityExperiment.JAVA_SELECTED.get(), "Java selected must be 1");
    }

    private static void testSessionAdmissionGate() {
        System.out.println("--> Test 5: Session Admission Gate");
        PacketAuthorityExperiment.resetForTesting(true, 64);
        PacketAuthorityExperiment.setReceiptVerifiedForTesting(true);

        // Without active session and token, tryAuthority must reject safely to Java
        boolean handled = PacketAuthorityExperiment.tryAuthority(null, null, null, 0xFFFF);
        assertFalse(handled, "Unadmitted session must fail closed to Java");
        assertTrue(PacketAuthorityExperiment.JAVA_SELECTED.get() > 0, "Java must be selected");
    }

    private static void testProductionAuthorityInvariant() {
        System.out.println("--> Test 6: Production Authority Invariant");
        assertFalse(PacketAuthorityExperiment.PRODUCTION_AUTHORITY, "PRODUCTION_AUTHORITY must be strictly false");
    }

    private static void testReceiptEmission() throws Exception {
        System.out.println("--> Test 7: Receipt Emission");
        PacketAuthorityExperiment.resetForTesting(true, 64);
        PacketAuthorityExperiment.setReceiptVerifiedForTesting(true);
        PacketAuthorityExperiment.RUST_SELECTED.set(5);
        PacketAuthorityExperiment.JAVA_SELECTED.set(10);
        PacketAuthorityExperiment.CAP_EXHAUSTED.set(2);
        PacketAuthorityExperiment.EXCLUDED_TE.set(3);

        File receiptFile = File.createTempFile("auth-exp-receipt-", ".json");
        PacketAuthorityExperiment.writeReceipt(receiptFile.toPath());
        assertTrue(receiptFile.exists(), "Receipt file must be created");

        String json = new String(Files.readAllBytes(receiptFile.toPath()));
        assertTrue(json.contains("\"production_authority\":false") || json.contains("\"production_authority\": false"), "Receipt must contain production_authority: false");
        assertTrue(json.contains("\"rust_selected\":5") || json.contains("\"rust_selected\": 5"), "Receipt must contain rust_selected: 5");
        assertTrue(json.contains("\"java_selected\":10") || json.contains("\"java_selected\": 10"), "Receipt must contain java_selected: 10");
        assertTrue(json.contains("\"cap_exhausted\":2") || json.contains("\"cap_exhausted\": 2"), "Receipt must contain cap_exhausted: 2");
        assertTrue(json.contains("\"excluded_te\":3") || json.contains("\"excluded_te\": 3"), "Receipt must contain excluded_te: 3");
        receiptFile.delete();
    }
}
