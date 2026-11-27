package io.github.mahennig.securitytesting.example.notes;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import jakarta.enterprise.context.ApplicationScoped;

/**
 * Simple in-memory store. Sequential IDs are deliberate: they make IDOR attempts easy to write,
 * which is exactly what the tests need to prove that ownership is enforced.
 */
@ApplicationScoped
public class NoteRepository {

    private final Map<Long, Note> notes = new ConcurrentHashMap<>();
    private final AtomicLong sequence = new AtomicLong();

    public Note create(String owner, NoteInput input) {
        long id = sequence.incrementAndGet();
        Note note = new Note(id, owner, input.title(), input.content());
        notes.put(id, note);
        return note;
    }

    public Optional<Note> findById(long id) {
        return Optional.ofNullable(notes.get(id));
    }

    public List<Note> findByOwner(String owner) {
        return notes.values().stream()
                .filter(note -> note.owner().equals(owner))
                .sorted(Comparator.comparingLong(Note::id))
                .toList();
    }

    public Note update(Note existing, NoteInput input) {
        Note updated = new Note(existing.id(), existing.owner(), input.title(), input.content());
        notes.put(existing.id(), updated);
        return updated;
    }

    public void delete(long id) {
        notes.remove(id);
    }

    public long count() {
        return notes.size();
    }

    public long countOwners() {
        return notes.values().stream().map(Note::owner).distinct().count();
    }
}
