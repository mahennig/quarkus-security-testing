package io.github.mahennig.securitytesting.example.api;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

import io.github.mahennig.securitytesting.example.notes.NoteRepository;

@Path("/api/admin")
@RolesAllowed("admin")
@Produces(MediaType.APPLICATION_JSON)
public class AdminResource {

    @Inject
    NoteRepository repository;

    @GET
    @Path("/stats")
    public Stats stats() {
        return new Stats(repository.count(), repository.countOwners());
    }

    public record Stats(long notes, long owners) {
    }
}
