package io.github.mahennig.securitytesting.lib.authz;

import static io.restassured.RestAssured.given;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.provider.Arguments;

import io.restassured.specification.RequestSpecification;

/**
 * An authorization matrix written as a Markdown table: one row per endpoint, one column per
 * identity, each cell holding the expected HTTP status.
 *
 * <pre>
 * | Method | Path             | ANONYMOUS | USER | ADMIN |
 * |--------|------------------|-----------|------|-------|
 * | GET    | /api/admin/stats | 401       | 403  | 200   |
 * </pre>
 *
 * Every cell becomes its own {@link Case}, so a JUnit {@code @ParameterizedTest} reports each
 * endpoint/identity combination separately.
 */
public final class AuthzMatrix {

    private static final Pattern CELL_SEPARATOR = Pattern.compile(Pattern.quote("|"));

    private AuthzMatrix() {
    }

    /** One cell of the matrix. */
    public record Case(String method, String path, String identity, int expectedStatus) {

        /**
         * Sends the request and asserts the status.
         *
         * @param request      request for this case's identity (with or without credentials, body, ...)
         * @param pathResolver replaces placeholders such as {@code {id}} in the path
         */
        public void verify(RequestSpecification request, UnaryOperator<String> pathResolver) {
            given().spec(request)
                    .when().request(method, pathResolver.apply(path))
                    .then().statusCode(expectedStatus);
        }

        @Override
        public String toString() {
            return method + " " + path + " as " + identity + " -> " + expectedStatus;
        }
    }

    /** Parses the table. Rows that do not start with {@code |} are ignored; the second table row is the separator. */
    public static List<Case> parse(String table) {
        List<String> lines = table.lines().map(String::strip).filter(line -> line.startsWith("|")).toList();
        if (lines.size() < 3) {
            throw new IllegalArgumentException("Expected a header, a separator and at least one row");
        }
        List<String> header = cells(lines.get(0));
        if (header.size() < 3 || !header.get(0).equalsIgnoreCase("method") || !header.get(1).equalsIgnoreCase("path")) {
            throw new IllegalArgumentException("Header must be '| Method | Path | <identity> ... |' but was " + header);
        }
        List<Case> cases = new ArrayList<>();
        for (String line : lines.subList(2, lines.size())) {
            List<String> row = cells(line);
            if (row.size() != header.size()) {
                throw new IllegalArgumentException("Row has " + row.size() + " cells, header has " + header.size()
                        + ": " + line);
            }
            for (int column = 2; column < row.size(); column++) {
                cases.add(new Case(row.get(0).toUpperCase(), row.get(1), header.get(column),
                        parseStatus(row.get(column), line)));
            }
        }
        return List.copyOf(cases);
    }

    /** The cases as named JUnit arguments, for {@code @MethodSource}. */
    public static Stream<Arguments> arguments(String table) {
        return parse(table).stream().map(c -> Arguments.of(Named.of(c.toString(), c)));
    }

    private static int parseStatus(String cell, String line) {
        try {
            int status = Integer.parseInt(cell);
            if (status < 100 || status > 599) {
                throw new NumberFormatException();
            }
            return status;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Not an HTTP status: '" + cell + "' in " + line, e);
        }
    }

    private static List<String> cells(String line) {
        String inner = line.endsWith("|") ? line.substring(1, line.length() - 1) : line.substring(1);
        return Arrays.stream(CELL_SEPARATOR.split(inner, -1)).map(String::strip).toList();
    }
}
