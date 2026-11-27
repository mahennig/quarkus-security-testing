package io.github.mahennig.securitytesting.example.notes;

import java.net.URI;
import java.util.List;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import io.quarkus.security.identity.SecurityIdentity;

/**
 * Notes of the current user.
 * <p>
 * Object-level authorization: a note that belongs to somebody else is answered with
 * {@code 404 Not Found}, exactly like a note that does not exist. Returning 403 would confirm
 * to an attacker that the ID exists (OWASP API1:2023, Broken Object Level Authorization).
 */
@Path("/api/notes")
@RolesAllowed("user")
@Produces(MediaType.APPLICATION_JSON)
public class NoteResource {

    @Inject
    SecurityIdentity identity;

    @Inject
    NoteRepository repository;

    /** Only ever true in the insecure-demo test profile, see InsecureDemoGuard. */
    @ConfigProperty(name = "notes.insecure-demo.skip-ownership-check", defaultValue = "false")
    boolean skipOwnershipCheck;

    @GET
    public List<Note> myNotes() {
        return repository.findByOwner(currentUser());
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response create(NoteInput input) {
        requireValid(input);
        Note note = repository.create(currentUser(), input);
        return Response.created(URI.create("/api/notes/" + note.id())).entity(note).build();
    }

    @GET
    @Path("/{id}")
    public Note get(@PathParam("id") long id) {
        return findOwnNote(id);
    }

    @PUT
    @Path("/{id}")
    @Consumes(MediaType.APPLICATION_JSON)
    public Note update(@PathParam("id") long id, NoteInput input) {
        Note existing = findOwnNote(id);
        requireValid(input);
        return repository.update(existing, input);
    }

    @DELETE
    @Path("/{id}")
    public void delete(@PathParam("id") long id) {
        Note existing = findOwnNote(id);
        repository.delete(existing.id());
    }

    private Note findOwnNote(long id) {
        return repository.findById(id)
                .filter(note -> skipOwnershipCheck || note.owner().equals(currentUser()))
                .orElseThrow(NotFoundException::new);
    }

    private String currentUser() {
        return identity.getPrincipal().getName();
    }

    private static void requireValid(NoteInput input) {
        if (input == null || !input.isValid()) {
            throw new BadRequestException();
        }
    }
}
