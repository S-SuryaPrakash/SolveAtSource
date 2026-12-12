package com.example.resolveX.repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.example.resolveX.entity.Incident;
import com.example.resolveX.entity.IncidentStatus;
import com.example.resolveX.entity.User;

import jakarta.persistence.LockModeType;

public interface IncidentRepository extends JpaRepository<Incident, Long>, JpaSpecificationExecutor<Incident> {

    /** Fetches creator and assignee with each page to avoid one query per incident. */
    @Override
    @EntityGraph(attributePaths = {"createdBy", "assignedTo"})
    Page<Incident> findAll(Specification<Incident> spec, Pageable pageable);

    /**
     * Loads an incident with a row lock (SELECT ... FOR UPDATE) so concurrent ownership checks and
     * assignment changes, such as two agents claiming the same incident, are serialized.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from Incident i where i.id = :id")
    Optional<Incident> lockById(@Param("id") Long id);

    /** Locks the incidents assigned to a user that are in one of the given statuses, in ID order. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from Incident i where i.assignedTo = :assignee and i.status in :statuses order by i.id")
    List<Incident> lockByAssigneeAndStatusIn(@Param("assignee") User assignee,
            @Param("statuses") Collection<IncidentStatus> statuses);
}
