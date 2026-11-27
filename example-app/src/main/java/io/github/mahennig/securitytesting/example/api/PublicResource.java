package io.github.mahennig.securitytesting.example.api;

import java.util.Map;

import jakarta.annotation.security.PermitAll;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

@Path("/api/public")
@PermitAll
@Produces(MediaType.APPLICATION_JSON)
public class PublicResource {

    @GET
    @Path("/info")
    public Map<String, String> info() {
        return Map.of("application", "example-app", "status", "ok");
    }
}
