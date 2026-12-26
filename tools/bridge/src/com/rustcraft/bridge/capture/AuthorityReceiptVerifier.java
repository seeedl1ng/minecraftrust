package com.rustcraft.bridge.capture;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Strict verifier for the machine-generated authority-review input receipt.
 *
 * The caller must run verify_closure_receipt.py first and pin the exact bytes
 * with rustcraft.packetAuthorityReceiptSha256. This class independently checks
 * the receipt structure, summary invariants and session reconciliation before
 * the bounded experiment can select a Rust-authored packet.
 */
final class AuthorityReceiptVerifier {
    private static final int MAX_RECEIPT_BYTES = 1024 * 1024;

    private AuthorityReceiptVerifier() { }

    /** Returns null on success, otherwise a stable fail-closed reason. */
    static String verify(Path path, String expectedSha256) {
        try {
            if (path == null || !Files.isRegularFile(path)) {
                return "closure input receipt is missing";
            }
            if (expectedSha256 == null || !expectedSha256.matches("[0-9a-f]{64}")) {
                return "receipt SHA-256 pin is missing or malformed";
            }
            long size = Files.size(path);
            if (size <= 0 || size > MAX_RECEIPT_BYTES) {
                return "receipt size is outside the accepted bound";
            }
            byte[] bytes = Files.readAllBytes(path);
            if (bytes.length == 0 || bytes.length > MAX_RECEIPT_BYTES) {
                return "receipt size changed outside the accepted bound";
            }
            String actualSha256 = sha256(bytes);
            if (!actualSha256.equals(expectedSha256)) {
                return "receipt SHA-256 does not match the launch-time pin";
            }

            String json;
            try {
                json = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException malformed) {
                return "receipt is not valid UTF-8";
            }

            Map<String, Object> root = object(new JsonParser(json).parse(), "root");
            requireString(root, "schema", "RUSTCRAFT_AUTHORITY_REVIEW_INPUT_RECEIPT_V1");
            requireString(root, "closure_verdict", "CLOSED");
            requireString(root, "closure_state", "LIVE_SHADOW_CLOSED");
            requireString(root, "gate_status", "READY_FOR_BOUNDED_AUTHORITY_EXPERIMENT");
            if (!Boolean.FALSE.equals(root.get("production_authority"))) {
                throw new IllegalArgumentException("production_authority must be false");
            }
            requireHex(root, "commit_sha", 40);
            requireHex(root, "closure_campaign_receipt_sha256", 64);
            requireHex(root, "canonical_profile_sha256", 64);
            requireHex(root, "campaign_jar_sha256", 64);
            nonEmptyString(root, "timestamp_utc");

            Map<String, Object> metrics = object(root.get("metrics"), "metrics");
            long denominator = nonNegative(metrics, "denominator");
            long comparePass = nonNegative(metrics, "compare_pass");
            long compareMismatch = nonNegative(metrics, "compare_mismatch");
            long observed = nonNegative(metrics, "observed");
            long dropped = nonNegative(metrics, "dropped");
            long excluded = nonNegative(metrics, "excluded");
            long ioOrigin = nonNegative(metrics, "io_origin_comparisons");
            nonNegative(metrics, "distinct_incarnations");
            long reloadCycles = nonNegative(metrics, "reload_cycles");
            long disqualified = nonNegative(metrics, "disqualified");
            long infraFailures = nonNegative(metrics, "infra_failures");
            long rcnsnap02 = nonNegative(metrics, "rcnsnap02_comparisons");
            double dropRate = nonNegativeNumber(metrics, "drop_rate");
            double exclusionRate = nonNegativeNumber(metrics, "exclusion_rate");

            if (denominator < 2000L || compareMismatch != 0L
                    || Math.addExact(comparePass, compareMismatch) != denominator) {
                throw new IllegalArgumentException("comparison denominator/mismatch contract failed");
            }
            if (dropRate > 0.10d || exclusionRate > 0.60d
                    || ioOrigin < 200L || nonNegative(metrics, "distinct_incarnations") < 300L
                    || reloadCycles < 20L || disqualified != 0L || infraFailures != 0L) {
                throw new IllegalArgumentException("closure thresholds are not satisfied");
            }
            if (observed <= 0L || dropped > observed || excluded > observed
                    || rcnsnap02 > comparePass) {
                throw new IllegalArgumentException("closure outcome totals are inconsistent");
            }
            if (Math.abs(dropRate - ((double) dropped / (double) observed)) > 1.0e-9d
                    || Math.abs(exclusionRate - ((double) excluded / (double) observed)) > 1.0e-9d) {
                throw new IllegalArgumentException("closure rates do not reconcile with outcome totals");
            }

            List<Object> sessions = array(root.get("sessions"), "sessions");
            if (sessions.size() < 2) {
                throw new IllegalArgumentException("at least two verified sessions are required");
            }
            Set<String> sessionIds = new HashSet<String>();
            Set<String> processIds = new HashSet<String>();
            long sumPass = 0L;
            long sumMismatch = 0L;
            long sumDropped = 0L;
            long sumExcluded = 0L;
            long sumObserved = 0L;
            long sumIoOrigin = 0L;
            long sumReloads = 0L;
            long sumRcsnap02 = 0L;
            for (int i = 0; i < sessions.size(); i++) {
                Map<String, Object> session = object(sessions.get(i), "sessions[" + i + "]");
                nonNegative(session, "session");
                String sessionId = nonEmptyString(session, "session_id");
                String processId = nonEmptyString(session, "process_id");
                if (!sessionIds.add(sessionId) || !processIds.add(processId)) {
                    throw new IllegalArgumentException("session_id and process_id must be unique");
                }
                long pass = nonNegative(session, "pass");
                long mismatch = nonNegative(session, "mismatch");
                long sessionDropped = nonNegative(session, "dropped");
                long sessionExcluded = nonNegative(session, "excluded");
                long sessionObserved = nonNegative(session, "observed");
                long sessionIoOrigin = nonNegative(session, "io_origin");
                nonNegative(session, "identities");
                long sessionReloads = nonNegative(session, "reload_cycles");
                long sessionRcsnap02 = nonNegative(session, "rcnsnap02");
                if (mismatch != 0L || Math.addExact(
                        Math.addExact(pass, mismatch),
                        Math.addExact(sessionDropped, sessionExcluded)) != sessionObserved) {
                    throw new IllegalArgumentException("session outcomes do not reconcile");
                }
                sumPass = Math.addExact(sumPass, pass);
                sumMismatch = Math.addExact(sumMismatch, mismatch);
                sumDropped = Math.addExact(sumDropped, sessionDropped);
                sumExcluded = Math.addExact(sumExcluded, sessionExcluded);
                sumObserved = Math.addExact(sumObserved, sessionObserved);
                sumIoOrigin = Math.addExact(sumIoOrigin, sessionIoOrigin);
                sumReloads = Math.addExact(sumReloads, sessionReloads);
                sumRcsnap02 = Math.addExact(sumRcsnap02, sessionRcsnap02);
            }
            if (sumPass != comparePass || sumMismatch != compareMismatch
                    || sumDropped != dropped || sumExcluded != excluded
                    || sumObserved != observed || sumIoOrigin != ioOrigin
                    || sumReloads != reloadCycles || sumRcsnap02 != rcnsnap02) {
                throw new IllegalArgumentException("session totals do not reconcile with aggregate metrics");
            }
            return null;
        } catch (Exception failure) {
            String message = failure.getMessage();
            return message == null || message.isEmpty()
                    ? "receipt verification failed" : message;
        }
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out = new StringBuilder(64);
        for (byte value : digest) {
            out.append(String.format("%02x", value & 0xff));
        }
        return out.toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value, String name) {
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException(name + " must be a JSON object");
        }
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> array(Object value, String name) {
        if (!(value instanceof List)) {
            throw new IllegalArgumentException(name + " must be a JSON array");
        }
        return (List<Object>) value;
    }

    private static String string(Map<String, Object> object, String key) {
        Object value = object.get(key);
        if (!(value instanceof String)) {
            throw new IllegalArgumentException(key + " must be a string");
        }
        return (String) value;
    }

    private static String nonEmptyString(Map<String, Object> object, String key) {
        String value = string(object, key);
        if (value.trim().isEmpty()) {
            throw new IllegalArgumentException(key + " must not be empty");
        }
        return value;
    }

    private static void requireString(Map<String, Object> object, String key, String expected) {
        if (!expected.equals(string(object, key))) {
            throw new IllegalArgumentException(key + " is not " + expected);
        }
    }

    private static void requireHex(Map<String, Object> object, String key, int length) {
        String value = string(object, key);
        if (value.length() != length || !value.matches("[0-9a-f]+")) {
            throw new IllegalArgumentException(key + " is not a lowercase hexadecimal digest");
        }
    }

    private static long nonNegative(Map<String, Object> object, String key) {
        Object value = object.get(key);
        if (!(value instanceof Long)) {
            throw new IllegalArgumentException(key + " must be an integer");
        }
        long result = ((Long) value).longValue();
        if (result < 0L) {
            throw new IllegalArgumentException(key + " must not be negative");
        }
        return result;
    }

    private static double nonNegativeNumber(Map<String, Object> object, String key) {
        Object value = object.get(key);
        if (!(value instanceof Number)) {
            throw new IllegalArgumentException(key + " must be numeric");
        }
        double result = ((Number) value).doubleValue();
        if (Double.isNaN(result) || Double.isInfinite(result) || result < 0.0d) {
            throw new IllegalArgumentException(key + " must be a finite nonnegative number");
        }
        return result;
    }

    /** Small strict JSON parser: rejects duplicate keys, malformed numbers and trailing data. */
    private static final class JsonParser {
        private final String input;
        private int offset;

        JsonParser(String input) {
            this.input = input;
        }

        Object parse() {
            skipWhitespace();
            Object value = parseValue(0);
            skipWhitespace();
            if (offset != input.length()) {
                fail("trailing data");
            }
            return value;
        }

        private Object parseValue(int depth) {
            if (depth > 64) fail("nesting limit exceeded");
            skipWhitespace();
            if (offset >= input.length()) fail("unexpected end of JSON");
            char c = input.charAt(offset);
            if (c == '{') return parseObject(depth + 1);
            if (c == '[') return parseArray(depth + 1);
            if (c == '"') return parseString();
            if (c == 't') { literal("true"); return Boolean.TRUE; }
            if (c == 'f') { literal("false"); return Boolean.FALSE; }
            if (c == 'n') { literal("null"); return null; }
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
            fail("unexpected JSON token");
            return null;
        }

        private Map<String, Object> parseObject(int depth) {
            offset++;
            skipWhitespace();
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            if (consume('}')) return result;
            while (true) {
                skipWhitespace();
                if (offset >= input.length() || input.charAt(offset) != '"') {
                    fail("object key must be a string");
                }
                String key = parseString();
                if (result.containsKey(key)) fail("duplicate object key");
                skipWhitespace();
                expect(':');
                result.put(key, parseValue(depth));
                skipWhitespace();
                if (consume('}')) return result;
                expect(',');
            }
        }

        private List<Object> parseArray(int depth) {
            offset++;
            skipWhitespace();
            List<Object> result = new ArrayList<Object>();
            if (consume(']')) return result;
            while (true) {
                result.add(parseValue(depth));
                skipWhitespace();
                if (consume(']')) return result;
                expect(',');
            }
        }

        private String parseString() {
            expect('"');
            StringBuilder result = new StringBuilder();
            while (offset < input.length()) {
                char c = input.charAt(offset++);
                if (c == '"') return result.toString();
                if (c < 0x20) fail("unescaped control character in string");
                if (c != '\\') {
                    result.append(c);
                    continue;
                }
                if (offset >= input.length()) fail("unfinished string escape");
                char escaped = input.charAt(offset++);
                switch (escaped) {
                    case '"': result.append('"'); break;
                    case '\\': result.append('\\'); break;
                    case '/': result.append('/'); break;
                    case 'b': result.append('\b'); break;
                    case 'f': result.append('\f'); break;
                    case 'n': result.append('\n'); break;
                    case 'r': result.append('\r'); break;
                    case 't': result.append('\t'); break;
                    case 'u':
                        if (offset + 4 > input.length()) fail("short unicode escape");
                        int code = 0;
                        for (int i = 0; i < 4; i++) {
                            int digit = Character.digit(input.charAt(offset++), 16);
                            if (digit < 0) fail("invalid unicode escape");
                            code = (code << 4) | digit;
                        }
                        result.append((char) code);
                        break;
                    default: fail("invalid string escape");
                }
            }
            fail("unterminated string");
            return null;
        }

        private Object parseNumber() {
            int start = offset;
            consume('-');
            if (consume('0')) {
                if (offset < input.length() && Character.isDigit(input.charAt(offset))) {
                    fail("leading zero in number");
                }
            } else {
                digits();
            }
            boolean decimal = false;
            if (consume('.')) {
                decimal = true;
                digits();
            }
            if (consume('e') || consume('E')) {
                decimal = true;
                if (!consume('+')) consume('-');
                digits();
            }
            String token = input.substring(start, offset);
            try {
                if (!decimal) return Long.valueOf(token);
                double value = Double.parseDouble(token);
                if (Double.isNaN(value) || Double.isInfinite(value)) fail("non-finite number");
                return Double.valueOf(value);
            } catch (NumberFormatException malformed) {
                fail("invalid or out-of-range number");
                return null;
            }
        }

        private void digits() {
            int start = offset;
            while (offset < input.length()) {
                char c = input.charAt(offset);
                if (c < '0' || c > '9') break;
                offset++;
            }
            if (offset == start) fail("expected digit");
        }

        private void literal(String expected) {
            if (!input.regionMatches(offset, expected, 0, expected.length())) {
                fail("invalid literal");
            }
            offset += expected.length();
        }

        private void skipWhitespace() {
            while (offset < input.length()) {
                char c = input.charAt(offset);
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') offset++;
                else break;
            }
        }

        private boolean consume(char expected) {
            if (offset < input.length() && input.charAt(offset) == expected) {
                offset++;
                return true;
            }
            return false;
        }

        private void expect(char expected) {
            if (!consume(expected)) fail("expected '" + expected + "'");
        }

        private void fail(String reason) {
            throw new IllegalArgumentException(reason + " at JSON offset " + offset);
        }
    }
}
