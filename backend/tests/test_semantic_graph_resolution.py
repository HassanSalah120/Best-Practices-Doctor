from analysis.call_graph_index import build_call_graph_index
from analysis.dependency_graph import build_dependency_graph
from schemas.facts import ClassInfo, Facts, MethodInfo, UseImport


def test_graphs_resolve_import_aliases_and_attributed_promoted_parameters() -> None:
    service_file = "app/Billing/CheckoutService.php"
    service_fqcn = "App\\Billing\\CheckoutService"
    gateway_fqcn = "Domain\\Payments\\Gateway"
    facts = Facts(
        project_path=".",
        classes=[
            ClassInfo(
                name="CheckoutService",
                fqcn=service_fqcn,
                namespace="App\\Billing",
                file_path=service_file,
                file_hash="service",
            ),
            ClassInfo(
                name="Gateway",
                fqcn=gateway_fqcn,
                namespace="Domain\\Payments",
                file_path="domain/Payments/Gateway.php",
                file_hash="gateway",
            ),
        ],
        methods=[
            MethodInfo(
                name="__construct",
                class_name="CheckoutService",
                class_fqcn=service_fqcn,
                file_path=service_file,
                file_hash="service",
                parameters=["#[Inject] private readonly PaymentGateway $gateway"],
                instantiations=["PaymentGateway"],
            ),
        ],
        use_imports=[
            UseImport(
                file_path=service_file,
                fqcn=gateway_fqcn,
                alias="PaymentGateway",
            ),
        ],
        php_namespaces={service_file: "App\\Billing"},
    )

    dependency_graph = build_dependency_graph(facts)
    call_graph = build_call_graph_index(facts)

    assert gateway_fqcn in dependency_graph.outgoing[service_fqcn]
    assert gateway_fqcn in call_graph.referenced_class_fqcns
