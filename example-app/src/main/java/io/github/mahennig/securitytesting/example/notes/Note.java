package io.github.mahennig.securitytesting.example.notes;

/**
 * A note that belongs to exactly one user (its {@code owner}).
 */
public record Note(long id, String owner, String title, String content) {
}
