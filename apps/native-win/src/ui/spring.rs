use iced::Color;

/// Second-order damped harmonic oscillator for tactile spring animations (stiffness/damping).
/// Consumes 0% CPU once settled (`is_settled()` returns true).
#[derive(Debug, Clone, Copy)]
pub struct SpringF32 {
    pub value: f32,
    pub velocity: f32,
    pub target: f32,
    pub stiffness: f32,
    pub damping: f32,
}

impl SpringF32 {
    pub fn new(initial: f32, stiffness: f32, damping: f32) -> Self {
        Self {
            value: initial,
            velocity: 0.0,
            target: initial,
            stiffness,
            damping,
        }
    }

    pub fn set_target(&mut self, target: f32) {
        self.target = target;
    }

    pub fn snap(&mut self, val: f32) {
        self.value = val;
        self.target = val;
        self.velocity = 0.0;
    }

    pub fn is_settled(&self) -> bool {
        (self.value - self.target).abs() < 0.001 && self.velocity.abs() < 0.002
    }

    pub fn step(&mut self, dt: f32) -> bool {
        if self.is_settled() {
            self.value = self.target;
            self.velocity = 0.0;
            return false;
        }
        let dt = dt.clamp(0.001, 0.04);
        let force = -self.stiffness * (self.value - self.target);
        let damping_force = -self.damping * self.velocity;
        let accel = force + damping_force;
        self.velocity += accel * dt;
        self.value += self.velocity * dt;
        if self.is_settled() {
            self.value = self.target;
            self.velocity = 0.0;
        }
        true
    }
}

/// Decaying horizontal shake curve for wrong password / biometric failure (340ms duration).
pub fn error_shake_offset(elapsed_secs: f32) -> f32 {
    if elapsed_secs < 0.0 || elapsed_secs >= 0.36 {
        return 0.0;
    }
    12.0 * (-7.5 * elapsed_secs).exp() * (46.0 * elapsed_secs).sin()
}

pub fn lerp_color(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}
