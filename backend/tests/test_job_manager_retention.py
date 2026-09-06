from core.job_manager import JobManager


def test_terminal_job_retention_is_bounded() -> None:
    manager = JobManager(max_retained_jobs=2)
    job_ids = [manager.create_job(f"project-{index}")[0] for index in range(3)]

    for job_id in job_ids:
        manager._remember_terminal_job(job_id)

    assert manager.get_job(job_ids[0]) is None
    assert manager.get_job(job_ids[1]) is not None
    assert manager.get_job(job_ids[2]) is not None
