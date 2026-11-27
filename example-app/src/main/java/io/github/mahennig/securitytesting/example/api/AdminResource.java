package io.github.mahennig.securitytesting.example.api;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

import io.github.mahennig.securitytesting.example.notes.NoteRepository;

@Path("/api/admin")
// The role comes from configuration (default "admin") so that the insecure-demo test profile
// can demonstrate a missing role check by setting it to "**" (any authenticated user).
@RolesAllowed("${notes.admin-role}")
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
