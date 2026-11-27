package io.github.mahennig.securitytesting.lib.authz;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.mahennig.securitytesting.lib.authz.AuthzMatrix.Case;

class AuthzMatrixTest {

    @Test
    void everyCellBecomesACase() {
        List<Case> cases = AuthzMatrix.parse("""
                | Method | Path        | ANONYMOUS | USER |
                |--------|-------------|-----------|------|
                | get    | /api/me     | 401       | 200  |
                | DELETE | /api/x/{id} | 401       | 204  |
                """);

        assertEquals(List.of(
                new Case("GET", "/api/me", "ANONYMOUS", 401),
                new Case("GET", "/api/me", "USER", 200),
                new Case("DELETE", "/api/x/{id}", "ANONYMOUS", 401),
                new Case("DELETE", "/api/x/{id}", "USER", 204)), cases);
        assertEquals("GET /api/me as USER -> 200", cases.get(1).toString());
    }

    @Test
    void rejectsRowsWithMissingCells() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> AuthzMatrix.parse("""
                | Method | Path    | ANONYMOUS | USER |
                |--------|---------|-----------|------|
                | GET    | /api/me | 401       |
                """));
        assertTrue(error.getMessage().contains("Row has 3 cells"), error.getMessage());
    }

    @Test
    void rejectsCellsThatAreNotHttpStatuses() {
        assertThrows(IllegalArgumentException.class, () -> AuthzMatrix.parse("""
                | Method | Path    | ANONYMOUS |
                |--------|---------|-----------|
                | GET    | /api/me | denied    |
                """));
    }

    @Test
    void rejectsAWrongHeader() {
        assertThrows(IllegalArgumentException.class, () -> AuthzMatrix.parse("""
                | Path    | Method | ANONYMOUS |
                |---------|--------|-----------|
                | /api/me | GET    | 401       |
                """));
    }
}
