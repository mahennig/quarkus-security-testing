package io.github.mahennig.securitytesting.example.notes;

/**
 * Request body for creating or updating a note. The owner is never taken from the request.
 */
public record NoteInput(String title, String content) {

    boolean isValid() {
        return title != null && !title.isBlank();
    }
}
