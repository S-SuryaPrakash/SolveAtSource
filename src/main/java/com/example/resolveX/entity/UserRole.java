package com.example.resolveX.entity;

/**
 * Fixed ResolveX roles. Route-level access lives in SecurityConfiguration; the capability methods
 * here back the incident ownership rules in the service layer.
 */
public enum UserRole {
    /** Platform administrator: user management plus full incident access. */
    ADMIN,
    /** Incident supervisor: assigns and updates any incident, but cannot manage users. */
    INCIDENT_MANAGER,
    /** Responder: works on incidents assigned to them and claims unassigned ones. */
    AGENT,
    /** Read-only access to incidents. */
    VIEWER;

    /** Whether this role may update and (re)assign every incident regardless of its assignee. */
    public boolean supervisesIncidents() {
        return this == ADMIN || this == INCIDENT_MANAGER;
    }

    /** Whether accounts with this role may be assigned incidents. */
    public boolean canBeAssignedIncidents() {
        return this != VIEWER;
    }
}
