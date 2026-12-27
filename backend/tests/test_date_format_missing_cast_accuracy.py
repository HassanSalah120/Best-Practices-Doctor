from __future__ import annotations

from rules.laravel.date_format_missing_cast import DateFormatMissingCastRule
from rules.laravel.manual_date_parsing_in_view import ManualDateParsingInViewRule
from schemas.facts import Facts


def test_date_format_missing_cast_recognizes_legacy_and_modern_casts():
    rule = DateFormatMissingCastRule()
    facts = Facts(project_path=".")

    # 1. Model with modern casts(): array
    modern_model = """<?php
namespace App\\Models;
use Illuminate\\Database\\Eloquent\\Model;

class Appointment extends Model
{
    protected function casts(): array
    {
        return [
            'scheduled_at' => 'datetime',
        ];
    }

    public function getFormattedScheduledAttribute()
    {
        // Scheduled is casted -> should NOT be flagged even if manually parsed
        return Carbon::parse($this->attributes['scheduled_at']);
    }

    public function getAdmittedAttribute()
    {
        // Admitted is NOT casted -> MUST be flagged as missing cast
        return Carbon::parse($this->attributes['admitted_at']);
    }
}
"""
    findings = rule.analyze_regex("app/Models/Appointment.php", modern_model, facts)
    assert len(findings) == 1
    assert "admitted_at" in findings[0].description
    assert findings[0].confidence >= 0.85

    # 2. Model with legacy protected $casts property
    legacy_model = """<?php
namespace App\\Models;
use Illuminate\\Database\\Eloquent\\Model;

class Patient extends Model
{
    protected $casts = [
        'dob' => 'date',
    ];

    public function getDobFormatted()
    {
        return Carbon::parse($this->attributes['dob']);
    }

    public function getDeceasedFormatted()
    {
        return Carbon::parse($this->attributes['deceased_at']);
    }
}
"""
    findings_legacy = rule.analyze_regex("app/Models/Patient.php", legacy_model, facts)
    assert len(findings_legacy) == 1
    assert "deceased_at" in findings_legacy[0].description


def test_date_format_missing_cast_ignores_non_model_files_and_format_calls():
    rule = DateFormatMissingCastRule()
    facts = Facts(project_path=".")

    # Action or Service calling ->format() on existing Carbon date
    service_code = """<?php
namespace App\\Services;
class AppointmentService
{
    public function formatSlot($slot)
    {
        return $slot->start_at->format('H:i');
    }

    public function getTodayString()
    {
        return now()->format('Y-m-d');
    }

    public function parseCustomInput($input)
    {
        return Carbon::createFromFormat('Y-m-d', $input);
    }
}
"""
    findings = rule.analyze_regex("app/Services/AppointmentService.php", service_code, facts)
    # Non-models must be completely ignored
    assert len(findings) == 0


def test_blade_date_parsing_is_handled_by_separate_view_rule():
    model_rule = DateFormatMissingCastRule()
    blade_rule = ManualDateParsingInViewRule()
    assert blade_rule.id == "manual-date-parsing-in-view"
    facts = Facts(project_path=".")

    blade_content = """
    <div>
        <span>{{ Carbon\\Carbon::parse($order->custom_date_string)->format('d/m/Y') }}</span>
        <span>{{ $order->created_at->format('Y-m-d') }}</span>
    </div>
    """

    # Model rule must NOT flag Blade files
    assert len(model_rule.analyze_regex("resources/views/order.blade.php", blade_content, facts)) == 0

    # Blade rule must flag Carbon::parse in view with advisory severity
    blade_findings = blade_rule.analyze_regex("resources/views/order.blade.php", blade_content, facts)
    assert len(blade_findings) == 1
    assert "Manual Carbon date parsing" in blade_findings[0].description
    assert blade_findings[0].severity.value == "low"
