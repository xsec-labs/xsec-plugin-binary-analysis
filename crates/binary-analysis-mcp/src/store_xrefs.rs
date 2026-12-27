use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde_json::Value;
use xsec_binary_analysis_core::{
    full_coverage, reference_item_value, CrossReference, ManagedSample, QueryResult,
    ReferenceDirection,
};

pub(crate) const MAX_XREF_RESULTS: usize = 512;

pub(crate) fn migrate_xrefs(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS xrefs(\
                revision_id TEXT NOT NULL, \
                assignment_id TEXT NOT NULL, \
                from_addr INTEGER NOT NULL, \
                to_addr INTEGER NOT NULL, \
                ref_type TEXT NOT NULL, \
                perm TEXT, \
                name TEXT, \
                refname TEXT\
            ); \
            CREATE INDEX IF NOT EXISTS idx_xrefs_to ON xrefs(revision_id, assignment_id, to_addr); \
            CREATE INDEX IF NOT EXISTS idx_xrefs_from ON xrefs(revision_id, assignment_id, from_addr); \
            CREATE TABLE IF NOT EXISTS xref_revisions(\
                revision_id TEXT NOT NULL, \
                assignment_id TEXT NOT NULL, \
                PRIMARY KEY(revision_id, assignment_id)\
            );",
        )
        .context("migrate binary analysis xref tables")?;
    Ok(())
}

pub(crate) fn replace_xrefs(
    connection: &Connection,
    revision_id: &str,
    assignment_id: &str,
    xrefs: &[CrossReference],
) -> Result<()> {
    connection.execute(
        "DELETE FROM xrefs WHERE revision_id=?1 AND assignment_id=?2",
        params![revision_id, assignment_id],
    )?;
    let mut statement = connection.prepare_cached(
        "INSERT INTO xrefs(revision_id, assignment_id, from_addr, to_addr, ref_type, perm, name, refname) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for xref in xrefs {
        statement.execute(params![
            revision_id,
            assignment_id,
            xref.from as i64,
            xref.to as i64,
            xref.ref_type,
            xref.perm,
            xref.name,
            xref.refname,
        ])?;
    }
    connection.execute(
        "INSERT OR REPLACE INTO xref_revisions(revision_id, assignment_id) VALUES(?1, ?2)",
        params![revision_id, assignment_id],
    )?;
    Ok(())
}

pub(crate) struct XrefQuery<'a> {
    pub revision_id: &'a str,
    pub assignment_id: &'a str,
    pub sample: &'a ManagedSample,
    pub address_va: u64,
    pub direction: ReferenceDirection,
}

pub(crate) fn query_references(
    connection: &Connection,
    request: XrefQuery<'_>,
) -> Result<QueryResult> {
    let indexed: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM xref_revisions WHERE revision_id=?1 AND assignment_id=?2)",
        params![request.revision_id, request.assignment_id],
        |row| row.get(0),
    )?;
    if !indexed {
        bail!(
            "cross-reference index is not available for this legacy analysis revision; \
             run binary_analysis_start(mode=full) to rebuild the index"
        );
    }
    let sql = match request.direction {
        ReferenceDirection::To => {
            "SELECT from_addr, to_addr, ref_type, perm, name, refname FROM xrefs \
             WHERE revision_id=?1 AND assignment_id=?2 AND to_addr=?3 \
             ORDER BY from_addr, to_addr LIMIT ?4"
        }
        ReferenceDirection::From => {
            "SELECT from_addr, to_addr, ref_type, perm, name, refname FROM xrefs \
             WHERE revision_id=?1 AND assignment_id=?2 AND from_addr=?3 \
             ORDER BY to_addr, from_addr LIMIT ?4"
        }
    };
    let fetch_limit = (MAX_XREF_RESULTS + 1) as i64;
    let mut statement = connection.prepare_cached(sql)?;
    let rows = statement.query_map(
        params![
            request.revision_id,
            request.assignment_id,
            request.address_va as i64,
            fetch_limit
        ],
        |row| {
            Ok(CrossReference {
                from: row.get::<_, i64>(0)? as u64,
                to: row.get::<_, i64>(1)? as u64,
                ref_type: row.get(2)?,
                perm: row.get(3)?,
                name: row.get(4)?,
                refname: row.get(5)?,
            })
        },
    )?;
    let mut items = Vec::new();
    let mut truncated = false;
    for row in rows {
        let xref = row?;
        if items.len() == MAX_XREF_RESULTS {
            truncated = true;
            break;
        }
        items.push(reference_item_value(request.sample, &xref));
    }
    Ok(QueryResult {
        item: Value::Array(items),
        coverage: full_coverage(),
        truncated,
    })
}
