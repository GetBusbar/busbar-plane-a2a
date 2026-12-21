// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pending plane-image test arms moved out of engine tests.

#[test]
#[ignore = "re-checked 2026-11-20: the trailers and refusal half runs on the shipped binary at dist/default tests/e2e_a2a_grpc_trailers.rs (e2e_a2a_grpc_trailers_call_whose_request_ends_in_trailers_is_answered_with_a_grpc_status, e2e_a2a_grpc_trailers_refused_call_still_closes_with_a_grpc_status_in_trailers). Byte-equal to 1.5.5 has no reference: 1.5.5 served no A2A route (testing/shadow-oracle/golden/1.5.5/cells/neutrality__routes__a2a-shaped-404.json is a plain 404 not_found_error) and no golden cell holds gRPC trailers. Needs an owner ruling naming the reference bytes (owner: the PM)"]
fn trailers_and_render_refusal_with_a_plane_double() {
    todo!("owner: W1-K8A (C-PLANE-TRAILERS)")
}
